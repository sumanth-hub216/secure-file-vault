"""Core application service coordinating encryption, disk storage, and SQLite."""

from __future__ import annotations

import hmac
import mimetypes
import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vault.config import VaultConfig
from vault.crypto import (
    InvalidPasswordError,
    InvalidVaultFormatError,
    TamperDetectedError,
    decrypt_bytes,
    encrypt_bytes,
    inspect_vault_blob,
    sha256_file,
)
from vault.db import VaultDatabase, utc_now_iso

INVALID_FILENAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]+')
TAG_CLEANER = re.compile(r"[^a-z0-9_-]+")


class VaultServiceError(Exception):
    """Base domain exception for vault service operations."""

    status_code: int = 400


class ValidationVaultError(VaultServiceError):
    """Raised when user input fails validation rules."""

    status_code = 400


class FileNotFoundVaultError(VaultServiceError):
    """Raised when the requested vault file ID does not exist."""

    status_code = 404


class AuthVaultError(VaultServiceError):
    """Raised when decryption fails due to an incorrect password."""

    status_code = 401


class IntegrityVaultError(VaultServiceError):
    """Raised when an encrypted payload is tampered, corrupted, or missing."""

    status_code = 409


@dataclass(frozen=True)
class DecryptedFile:
    """Decrypted file payload and download metadata."""

    original_name: str
    mime_type: str
    plaintext: bytes


def sanitize_filename(raw_name: str) -> str:
    """Normalize an uploaded filename while preserving its extension safely."""
    leaf = Path(raw_name.replace("\\", "/")).name.strip()
    cleaned = INVALID_FILENAME_CHARS.sub("_", leaf).strip(" .")
    if not cleaned:
        return "untitled.bin"
    if len(cleaned) <= 180:
        return cleaned
    stem = Path(cleaned).stem[:140]
    suffix = Path(cleaned).suffix[:32]
    return f"{stem}{suffix}" or "untitled.bin"


def normalize_tags(raw_tags: str | list[str] | None) -> list[str]:
    """Parse and deduplicate comma-separated or list-provided tags."""
    if raw_tags is None:
        return []
    candidates = raw_tags.split(",") if isinstance(raw_tags, str) else list(raw_tags)
    seen: set[str] = set()
    normalized: list[str] = []
    for item in candidates:
        slug = TAG_CLEANER.sub("-", item.strip().lower()).strip("-")[:24]
        if slug and slug not in seen:
            seen.add(slug)
            normalized.append(slug)
        if len(normalized) >= 10:
            break
    return normalized


class VaultService:
    """High-level coordinator for encrypted uploads, verification, and decryption."""

    def __init__(self, config: VaultConfig) -> None:
        self.config = config
        self.config.ensure_directories()
        self.db = VaultDatabase(self.config.db_path)
        self.db.init_schema()

    def _resolve_blob_path(self, storage_filename: str) -> Path:
        blobs_root = self.config.blobs_dir.resolve()
        candidate = (blobs_root / storage_filename).resolve()
        if not candidate.is_relative_to(blobs_root) or candidate == blobs_root:
            raise IntegrityVaultError("Unsafe storage path detected outside vault root.")
        return candidate

    def _atomic_write_bytes(self, target_path: Path, payload: bytes) -> None:
        tmp_path = target_path.with_name(f".{target_path.name}.{uuid.uuid4().hex}.tmp")
        try:
            with tmp_path.open("wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target_path)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    @staticmethod
    def _secure_delete_file(path: Path) -> None:
        if not path.exists() or not path.is_file():
            return
        size = path.stat().st_size
        if size > 0:
            with path.open("r+b") as handle:
                remaining = size
                zero_chunk = b"\x00" * 65_536
                while remaining > 0:
                    step = min(remaining, len(zero_chunk))
                    handle.write(zero_chunk[:step])
                    remaining -= step
                handle.flush()
                os.fsync(handle.fileno())
        path.unlink(missing_ok=True)

    def upload_file(
        self,
        *,
        filename: str,
        payload: bytes,
        password: str,
        mime_type: str | None = None,
        tags: str | list[str] | None = None,
        notes: str = "",
        client_ip: str = "127.0.0.1",
    ) -> dict[str, Any]:
        """Encrypt ``payload`` with AES-256-GCM, store blob atomically, and index metadata."""
        if not isinstance(password, str) or len(password) < self.config.min_password_length:
            raise ValidationVaultError(
                f"Password must be at least {self.config.min_password_length} characters long."
            )
        if len(payload) > self.config.max_file_size_bytes:
            max_mb = self.config.max_file_size_bytes // (1024 * 1024)
            raise ValidationVaultError(f"File exceeds maximum vault limit of {max_mb} MiB.")

        safe_name = sanitize_filename(filename)
        guessed_mime, _ = mimetypes.guess_type(safe_name)
        resolved_mime = (mime_type or "").strip() or guessed_mime or "application/octet-stream"
        cleaned_notes = notes.strip()[:500]
        cleaned_tags = normalize_tags(tags)

        file_id = str(uuid.uuid4())
        storage_filename = f"{file_id}.vault"
        blob_path = self._resolve_blob_path(storage_filename)

        encrypted = encrypt_bytes(
            plaintext=payload,
            password=password,
            file_id=file_id,
            original_name=safe_name,
            config=self.config,
        )

        now = utc_now_iso()
        record = {
            "id": file_id,
            "original_name": safe_name,
            "mime_type": resolved_mime,
            "original_size": len(payload),
            "encrypted_size": encrypted.encrypted_size,
            "storage_filename": storage_filename,
            "plaintext_sha256": encrypted.plaintext_sha256,
            "ciphertext_sha256": encrypted.ciphertext_sha256,
            "cipher_algorithm": "AES-256-GCM",
            "kdf_algorithm": "PBKDF2-HMAC-SHA256",
            "kdf_iterations": encrypted.iterations,
            "salt_hex": encrypted.salt_hex,
            "nonce_hex": encrypted.nonce_hex,
            "status": "VERIFIED",
            "notes": cleaned_notes,
            "created_at": now,
            "last_verified_at": now,
        }

        self._atomic_write_bytes(blob_path, encrypted.blob_bytes)
        try:
            return self.db.insert_file(
                file_record=record,
                tags=cleaned_tags,
                client_ip=client_ip,
            )
        except Exception:
            blob_path.unlink(missing_ok=True)
            raise

    def verify_file(
        self,
        file_id: str,
        *,
        check_type: str = "SCAN_SINGLE",
        client_ip: str = "127.0.0.1",
    ) -> dict[str, Any]:
        """Verify on-disk existence, SFV1 header validity, size, and SHA-256 hash."""
        record = self.db.get_file(file_id)
        if record is None:
            raise FileNotFoundVaultError(f"Vault file '{file_id}' was not found.")

        blob_path = self._resolve_blob_path(record["storage_filename"])
        expected_sha = record["ciphertext_sha256"]

        if not blob_path.exists() or not blob_path.is_file():
            checked_at = self.db.record_integrity_check(
                file_id=file_id,
                file_name=record["original_name"],
                new_status="MISSING",
                check_type=check_type,
                result="MISSING",
                expected_sha256=expected_sha,
                actual_sha256=None,
                details="Encrypted blob is missing from vault storage.",
                audit_event_type="VERIFY_FAIL",
                audit_severity="CRITICAL",
                audit_message=f"MISSING BLOB: '{record['original_name']}' could not be found on disk.",
                client_ip=client_ip,
            )
            return {
                "file_id": file_id,
                "original_name": record["original_name"],
                "status": "MISSING",
                "result": "MISSING",
                "expected_sha256": expected_sha,
                "actual_sha256": None,
                "details": "Encrypted blob is missing from vault storage.",
                "checked_at": checked_at,
            }

        actual_sha = sha256_file(blob_path)
        actual_size = blob_path.stat().st_size

        header_error: str | None = None
        try:
            blob_head = blob_path.read_bytes()
            inspect_vault_blob(blob_head, config=self.config)
        except InvalidVaultFormatError as exc:
            header_error = str(exc)

        hash_matches = hmac.compare_digest(actual_sha, expected_sha)
        size_matches = actual_size == record["encrypted_size"]

        if hash_matches and size_matches and header_error is None:
            details = "SHA-256 digest and SFV1 container header match stored baseline."
            checked_at = self.db.record_integrity_check(
                file_id=file_id,
                file_name=record["original_name"],
                new_status="VERIFIED",
                check_type=check_type,
                result="PASSED",
                expected_sha256=expected_sha,
                actual_sha256=actual_sha,
                details=details,
                audit_event_type="VERIFY_PASS",
                audit_severity="INFO",
                audit_message=f"Integrity verified for '{record['original_name']}' (SHA-256 match).",
                client_ip=client_ip,
            )
            return {
                "file_id": file_id,
                "original_name": record["original_name"],
                "status": "VERIFIED",
                "result": "PASSED",
                "expected_sha256": expected_sha,
                "actual_sha256": actual_sha,
                "details": details,
                "checked_at": checked_at,
            }

        reasons: list[str] = []
        if not hash_matches:
            reasons.append("ciphertext SHA-256 mismatch")
        if not size_matches:
            reasons.append(
                f"byte size changed ({actual_size} vs expected {record['encrypted_size']})"
            )
        if header_error:
            reasons.append(header_error)

        details = "Tampering detected: " + "; ".join(reasons) + "."
        checked_at = self.db.record_integrity_check(
            file_id=file_id,
            file_name=record["original_name"],
            new_status="TAMPERED",
            check_type=check_type,
            result="TAMPERED",
            expected_sha256=expected_sha,
            actual_sha256=actual_sha,
            details=details,
            audit_event_type="VERIFY_FAIL",
            audit_severity="CRITICAL",
            audit_message=f"TAMPER ALERT on '{record['original_name']}': {details}",
            client_ip=client_ip,
        )
        return {
            "file_id": file_id,
            "original_name": record["original_name"],
            "status": "TAMPERED",
            "result": "TAMPERED",
            "expected_sha256": expected_sha,
            "actual_sha256": actual_sha,
            "details": details,
            "checked_at": checked_at,
        }

    def verify_all(self, *, client_ip: str = "127.0.0.1") -> dict[str, Any]:
        """Run integrity verification across all files stored in the vault."""
        files = self.db.list_files(sort="oldest")
        outcomes = [
            self.verify_file(item["id"], check_type="SCAN_ALL", client_ip=client_ip)
            for item in files
        ]
        verified = sum(1 for o in outcomes if o["status"] == "VERIFIED")
        tampered = sum(1 for o in outcomes if o["status"] == "TAMPERED")
        missing = sum(1 for o in outcomes if o["status"] == "MISSING")
        return {
            "total_scanned": len(outcomes),
            "verified": verified,
            "tampered": tampered,
            "missing": missing,
            "outcomes": outcomes,
            "scanned_at": utc_now_iso(),
        }

    def decrypt_file(
        self,
        file_id: str,
        *,
        password: str,
        client_ip: str = "127.0.0.1",
    ) -> DecryptedFile:
        """Verify integrity and decrypt a vault file using the user's password."""
        if not password:
            raise ValidationVaultError("Decryption password is required.")

        record = self.db.get_file(file_id)
        if record is None:
            raise FileNotFoundVaultError(f"Vault file '{file_id}' was not found.")

        blob_path = self._resolve_blob_path(record["storage_filename"])
        if not blob_path.exists() or not blob_path.is_file():
            self.db.record_integrity_check(
                file_id=file_id,
                file_name=record["original_name"],
                new_status="MISSING",
                check_type="DECRYPT_CHECK",
                result="MISSING",
                expected_sha256=record["ciphertext_sha256"],
                actual_sha256=None,
                details="Cannot decrypt: encrypted blob is missing from disk.",
                audit_event_type="VERIFY_FAIL",
                audit_severity="CRITICAL",
                audit_message=f"Decryption aborted: '{record['original_name']}' blob is missing.",
                client_ip=client_ip,
            )
            raise IntegrityVaultError(
                "Encrypted file is missing from vault storage and cannot be decrypted."
            )

        blob_bytes = blob_path.read_bytes()
        try:
            plaintext = decrypt_bytes(
                blob_bytes=blob_bytes,
                password=password,
                file_id=record["id"],
                original_name=record["original_name"],
                expected_plaintext_sha256=record["plaintext_sha256"],
                expected_ciphertext_sha256=record["ciphertext_sha256"],
                config=self.config,
            )
        except (TamperDetectedError, InvalidVaultFormatError) as exc:
            actual_sha = sha256_file(blob_path)
            self.db.record_integrity_check(
                file_id=file_id,
                file_name=record["original_name"],
                new_status="TAMPERED",
                check_type="DECRYPT_CHECK",
                result="TAMPERED",
                expected_sha256=record["ciphertext_sha256"],
                actual_sha256=actual_sha,
                details=str(exc),
                audit_event_type="VERIFY_FAIL",
                audit_severity="CRITICAL",
                audit_message=f"Decryption blocked for '{record['original_name']}': {exc}",
                client_ip=client_ip,
            )
            raise IntegrityVaultError(
                "File integrity check failed — unauthorized modification detected. Decryption blocked."
            ) from exc
        except InvalidPasswordError as exc:
            self.db.record_audit_event(
                file_id=file_id,
                file_name_snapshot=record["original_name"],
                event_type="DECRYPT_AUTH_FAIL",
                severity="WARNING",
                message=f"Failed decryption attempt on '{record['original_name']}' (invalid password).",
                client_ip=client_ip,
            )
            raise AuthVaultError("Incorrect decryption password.") from exc

        self.db.mark_decrypted(
            file_id=file_id,
            file_name=record["original_name"],
            client_ip=client_ip,
        )
        return DecryptedFile(
            original_name=record["original_name"],
            mime_type=record["mime_type"],
            plaintext=plaintext,
        )

    def simulate_tamper(
        self,
        file_id: str,
        *,
        client_ip: str = "127.0.0.1",
    ) -> dict[str, Any]:
        """Flip 1 bit in the stored .vault blob to demonstrate tamper detection."""
        record = self.db.get_file(file_id)
        if record is None:
            raise FileNotFoundVaultError(f"Vault file '{file_id}' was not found.")

        blob_path = self._resolve_blob_path(record["storage_filename"])
        if not blob_path.exists() or not blob_path.is_file():
            raise IntegrityVaultError("Encrypted blob is missing; cannot simulate tampering.")

        blob = bytearray(blob_path.read_bytes())
        if not blob:
            raise IntegrityVaultError("Encrypted blob is empty.")

        blob[-1] ^= 0x01
        self._atomic_write_bytes(blob_path, bytes(blob))
        new_disk_sha = sha256_file(blob_path)

        self.db.record_audit_event(
            file_id=file_id,
            file_name_snapshot=record["original_name"],
            event_type="TAMPER_SIMULATED",
            severity="WARNING",
            message=(
                f"Security lab: flipped 1 bit in encrypted payload of '{record['original_name']}'. "
                "Run integrity verification to inspect detection."
            ),
            client_ip=client_ip,
        )
        return {
            "file_id": file_id,
            "original_name": record["original_name"],
            "baseline_ciphertext_sha256": record["ciphertext_sha256"],
            "modified_disk_sha256": new_disk_sha,
            "message": "1 bit modified on disk. Run Verify Integrity to detect the change.",
        }

    def delete_file(
        self,
        file_id: str,
        *,
        client_ip: str = "127.0.0.1",
    ) -> dict[str, Any]:
        """Securely wipe the encrypted blob from disk and remove SQLite metadata."""
        record = self.db.get_file(file_id)
        if record is None:
            raise FileNotFoundVaultError(f"Vault file '{file_id}' was not found.")

        blob_path = self._resolve_blob_path(record["storage_filename"])
        self._secure_delete_file(blob_path)
        self.db.delete_file(
            file_id=file_id,
            file_name_snapshot=record["original_name"],
            client_ip=client_ip,
        )
        return {
            "deleted_id": file_id,
            "original_name": record["original_name"],
        }
