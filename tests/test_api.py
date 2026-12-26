"""Integration tests for the Flask REST API and web dashboard endpoints."""

from __future__ import annotations

import io

from flask.testing import FlaskClient


def test_dashboard_and_health_headers(client: FlaskClient) -> None:
    page = client.get("/")
    assert page.status_code == 200
    assert b"SecureVault" in page.data
    assert page.headers["X-Content-Type-Options"] == "nosniff"
    assert page.headers["X-Frame-Options"] == "SAMEORIGIN"
    assert page.headers["Referrer-Policy"] == "no-referrer"

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.headers["Cache-Control"] == "no-store"
    data = health.get_json()
    assert data["status"] == "ok"
    assert data["cipher"] == "AES-256-GCM"


def test_upload_list_filter_verify_decrypt_tamper_delete_api(client: FlaskClient) -> None:
    raw_content = b'{"api_key":"sk_live_demo_9911"}'
    upload_res = client.post(
        "/api/files",
        data={
            "file": (io.BytesIO(raw_content), "prod_keys.json"),
            "password": "MyStrongVaultPass!88",
            "tags": "keys, prod",
            "notes": "Production secret config",
        },
        content_type="multipart/form-data",
    )
    assert upload_res.status_code == 201
    created = upload_res.get_json()["file"]
    file_id = created["id"]

    # Stats & filtered listing
    stats = client.get("/api/stats").get_json()
    assert stats["total_files"] == 1
    assert stats["verified_count"] == 1

    listed = client.get("/api/files?q=prod&tag=keys&status=VERIFIED").get_json()
    assert listed["count"] == 1
    assert listed["files"][0]["id"] == file_id

    # Details endpoint includes integrity history & audit logs
    details = client.get(f"/api/files/{file_id}").get_json()
    assert len(details["integrity_checks"]) == 1
    assert len(details["audit_logs"]) == 1

    # Wrong password -> 401
    bad_decrypt = client.post(
        f"/api/files/{file_id}/decrypt",
        json={"password": "WrongPassword99"},
    )
    assert bad_decrypt.status_code == 401

    # Correct password -> 200 binary download with no-store
    ok_decrypt = client.post(
        f"/api/files/{file_id}/decrypt",
        json={"password": "MyStrongVaultPass!88"},
    )
    assert ok_decrypt.status_code == 200
    assert ok_decrypt.data == raw_content
    assert "attachment" in ok_decrypt.headers["Content-Disposition"]
    assert "no-store" in ok_decrypt.headers["Cache-Control"]

    # Simulate tamper -> Verify All catches it -> Decrypt returns 409
    tamper_res = client.post(f"/api/files/{file_id}/simulate-tamper")
    assert tamper_res.status_code == 200

    scan_res = client.post("/api/verify-all").get_json()
    assert scan_res["tampered"] == 1

    blocked_decrypt = client.post(
        f"/api/files/{file_id}/decrypt",
        json={"password": "MyStrongVaultPass!88"},
    )
    assert blocked_decrypt.status_code == 409

    # Audit & check logs endpoints
    audits = client.get("/api/audit-logs?severity=CRITICAL").get_json()["logs"]
    assert len(audits) >= 1
    checks = client.get(f"/api/integrity-checks?file_id={file_id}").get_json()["checks"]
    assert len(checks) >= 2

    # Delete removes entry cleanly
    del_res = client.delete(f"/api/files/{file_id}")
    assert del_res.status_code == 200
    assert client.get(f"/api/files/{file_id}").status_code == 404


def test_upload_validation_errors(client: FlaskClient) -> None:
    missing_file = client.post("/api/files", data={"password": "ValidPassword123"})
    assert missing_file.status_code == 400

    short_pw = client.post(
        "/api/files",
        data={"file": (io.BytesIO(b"hello"), "hello.txt"), "password": "123"},
        content_type="multipart/form-data",
    )
    assert short_pw.status_code == 400
