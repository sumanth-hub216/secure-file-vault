"""Application factory and CLI server runner for Secure Encrypted File Vault."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from flask import Flask, Response, jsonify

from vault.config import BASE_DIR, VaultConfig
from vault.routes import vault_bp
from vault.service import VaultService


def create_app(config: VaultConfig | None = None) -> Flask:
    """Create and configure a Flask application instance."""
    cfg = config or VaultConfig.from_base_dir()
    app = Flask(
        __name__,
        template_folder=str(BASE_DIR / "templates"),
        static_folder=str(BASE_DIR / "static"),
    )
    app.config["MAX_CONTENT_LENGTH"] = cfg.max_file_size_bytes + (1024 * 1024)
    app.config["JSON_SORT_KEYS"] = False

    service = VaultService(cfg)
    app.extensions["vault_service"] = service

    app.register_blueprint(vault_bp)

    @app.errorhandler(413)
    def payload_too_large(_err: Exception) -> tuple[Response, int]:
        max_mb = cfg.max_file_size_bytes // (1024 * 1024)
        return (
            jsonify(
                {
                    "error": f"Upload exceeds maximum vault size limit ({max_mb} MiB).",
                    "code": "PayloadTooLarge",
                }
            ),
            413,
        )

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if response.mimetype == "application/json":
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    return app


def main() -> None:
    """Run the local development server."""
    parser = argparse.ArgumentParser(
        description="Run the Secure Encrypted File Vault & Integrity Verifier web dashboard."
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("VAULT_HOST", "127.0.0.1"),
        help="Interface to bind (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("VAULT_PORT", "5050")),
        help="Port to listen on (default: 5050)",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Override directory for encrypted blobs and vault.db",
    )
    args = parser.parse_args()

    cfg = VaultConfig.from_base_dir(args.data_dir)
    app = create_app(cfg)
    print(f"Secure File Vault running at http://{args.host}:{args.port}")
    print(f"Vault storage directory: {cfg.data_dir}")
    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
