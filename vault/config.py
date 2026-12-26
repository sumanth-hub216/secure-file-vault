"""Configuration management for the Secure Encrypted File Vault."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class VaultConfig:
    """Immutable configuration settings for a vault instance."""

    data_dir: Path
    blobs_dir: Path
    db_path: Path
    max_file_size_bytes: int = 50 * 1024 * 1024  # 50 MiB default limit
    pbkdf2_iterations: int = 600_000
    min_password_length: int = 6
    magic_header: bytes = b"SFV1"
    format_version: int = 1
    kdf_id_pbkdf2_sha256: int = 1
    salt_bytes: int = 16
    nonce_bytes: int = 12
    key_bytes: int = 32  # AES-256

    @classmethod
    def from_base_dir(cls, data_dir: str | Path | None = None) -> "VaultConfig":
        """Build configuration rooted at ``data_dir`` (or ``VAULT_DATA_DIR``)."""
        resolved_data_dir = Path(
            data_dir
            or os.environ.get("VAULT_DATA_DIR")
            or (BASE_DIR / "vault_data")
        ).resolve()
        blobs_dir = resolved_data_dir / "blobs"
        db_path = resolved_data_dir / "vault.db"

        max_mb = int(os.environ.get("VAULT_MAX_FILE_MB", "50"))
        iterations = int(os.environ.get("VAULT_PBKDF2_ITERATIONS", "600000"))

        return cls(
            data_dir=resolved_data_dir,
            blobs_dir=blobs_dir,
            db_path=db_path,
            max_file_size_bytes=max_mb * 1024 * 1024,
            pbkdf2_iterations=iterations,
        )

    def ensure_directories(self) -> None:
        """Create required vault storage directories if they do not exist."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
