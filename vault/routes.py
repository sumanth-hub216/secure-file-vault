"""HTTP routes and REST API endpoints for the Secure Encrypted File Vault."""

from __future__ import annotations

import io
from flask import (
    Blueprint,
    Response,
    current_app,
    jsonify,
    render_template,
    request,
    send_file,
)

from vault.service import (
    FileNotFoundVaultError,
    ValidationVaultError,
    VaultService,
    VaultServiceError,
)

vault_bp = Blueprint("vault", __name__)


def _service() -> VaultService:
    return current_app.extensions["vault_service"]


def _client_ip() -> str:
    return request.remote_addr or "127.0.0.1"


@vault_bp.errorhandler(VaultServiceError)
def handle_vault_error(exc: VaultServiceError) -> tuple[Response, int]:
    """Serialize domain errors into clean JSON responses."""
    return jsonify({"error": str(exc), "code": type(exc).__name__}), exc.status_code


@vault_bp.get("/")
def index() -> str:
    """Render the Secure Encrypted File Vault web dashboard."""
    cfg = _service().config
    return render_template(
        "index.html",
        max_file_mb=cfg.max_file_size_bytes // (1024 * 1024),
        min_password_length=cfg.min_password_length,
        pbkdf2_iterations=cfg.pbkdf2_iterations,
    )


@vault_bp.get("/api/health")
def api_health() -> Response:
    """Return service health and active cryptographic policy parameters."""
    cfg = _service().config
    return jsonify(
        {
            "status": "ok",
            "cipher": "AES-256-GCM",
            "kdf": "PBKDF2-HMAC-SHA256",
            "pbkdf2_iterations": cfg.pbkdf2_iterations,
            "max_file_size_bytes": cfg.max_file_size_bytes,
            "min_password_length": cfg.min_password_length,
        }
    )


@vault_bp.get("/api/stats")
def api_stats() -> Response:
    """Return aggregated vault metrics, counts, and tag distribution."""
    return jsonify(_service().db.get_stats())


@vault_bp.get("/api/files")
def api_list_files() -> Response:
    """List encrypted files filtered by search query, status, tag, and sort order."""
    search = request.args.get("q", "")
    status = request.args.get("status", "ALL").upper()
    tag = request.args.get("tag", "ALL")
    sort = request.args.get("sort", "newest")
    files = _service().db.list_files(search=search, status=status, tag=tag, sort=sort)
    return jsonify({"files": files, "count": len(files)})


@vault_bp.get("/api/files/<file_id>")
def api_get_file(file_id: str) -> Response:
    """Return detailed metadata, integrity history, and audit trail for a file."""
    details = _service().db.get_file_details(file_id)
    if details is None:
        raise FileNotFoundVaultError(f"Vault file '{file_id}' was not found.")
    return jsonify(details)


@vault_bp.post("/api/files")
def api_upload_file() -> tuple[Response, int]:
    """Encrypt an uploaded file with AES-256-GCM and record SHA-256 baselines."""
    uploaded = request.files.get("file")
    if uploaded is None or not (uploaded.filename or "").strip():
        raise ValidationVaultError("Please choose a file to encrypt and upload.")

    password = request.form.get("password", "")
    tags = request.form.get("tags", "")
    notes = request.form.get("notes", "")
    payload = uploaded.read()

    created = _service().upload_file(
        filename=uploaded.filename or "untitled.bin",
        payload=payload,
        password=password,
        mime_type=uploaded.mimetype,
        tags=tags,
        notes=notes,
        client_ip=_client_ip(),
    )
    return jsonify({"file": created, "message": "File encrypted and stored securely."}), 201


@vault_bp.post("/api/files/<file_id>/verify")
def api_verify_file(file_id: str) -> Response:
    """Run live SHA-256 and SFV1 container verification on one vault file."""
    outcome = _service().verify_file(file_id, client_ip=_client_ip())
    return jsonify(outcome)


@vault_bp.post("/api/verify-all")
def api_verify_all() -> Response:
    """Verify integrity across every file stored in the vault."""
    report = _service().verify_all(client_ip=_client_ip())
    return jsonify(report)


@vault_bp.post("/api/files/<file_id>/decrypt")
def api_decrypt_file(file_id: str) -> Response:
    """Verify integrity, decrypt with user password, and stream original bytes."""
    data = request.get_json(silent=True) or {}
    password = data.get("password")
    if password is None:
        password = request.form.get("password", "")

    decrypted = _service().decrypt_file(
        file_id,
        password=password,
        client_ip=_client_ip(),
    )
    response = send_file(
        io.BytesIO(decrypted.plaintext),
        as_attachment=True,
        download_name=decrypted.original_name,
        mimetype="application/octet-stream",
    )
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["X-Original-Mime"] = decrypted.mime_type
    return response


@vault_bp.post("/api/files/<file_id>/simulate-tamper")
def api_simulate_tamper(file_id: str) -> Response:
    """Flip 1 bit on disk for live integrity verification testing."""
    result = _service().simulate_tamper(file_id, client_ip=_client_ip())
    return jsonify(result)


@vault_bp.delete("/api/files/<file_id>")
def api_delete_file(file_id: str) -> Response:
    """Securely purge encrypted file from disk and delete its vault entry."""
    outcome = _service().delete_file(file_id, client_ip=_client_ip())
    return jsonify(outcome)


@vault_bp.get("/api/audit-logs")
def api_audit_logs() -> Response:
    """Return recent security audit events."""
    limit = request.args.get("limit", default=50, type=int) or 50
    severity = request.args.get("severity", default="ALL").upper()
    logs = _service().db.list_audit_logs(limit=limit, severity=severity)
    return jsonify({"logs": logs})


@vault_bp.get("/api/integrity-checks")
def api_integrity_checks() -> Response:
    """Return recent integrity check runs."""
    limit = request.args.get("limit", default=50, type=int) or 50
    file_id = request.args.get("file_id")
    checks = _service().db.list_integrity_checks(limit=limit, file_id=file_id)
    return jsonify({"checks": checks})
