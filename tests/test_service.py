"""Service and SQLite persistence tests for vault workflows and security invariants."""

from __future__ import annotations

import pytest

from vault.service import (
    AuthVaultError,
    IntegrityVaultError,
    ValidationVaultError,
    VaultService,
    sanitize_filename,
)


def test_sanitize_filename_strips_traversal_paths() -> None:
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("C:\\Users\\demo\\..\\keys.pem") == "keys.pem"
    assert sanitize_filename("   ...  ") == "untitled.bin"


def test_upload_verify_tamper_decrypt_delete_lifecycle(vault_service: VaultService) -> None:
    payload = b"Account: 4242-XXXX-9910\nPIN: 0000"
    created = vault_service.upload_file(
        filename="bank_notes.txt",
        payload=payload,
        password="VaultSecret!77",
        tags="finance, keys, finance",
        notes="Quarterly backup",
    )

    assert created["status"] == "VERIFIED"
    assert created["tags"] == ["finance", "keys"]
    assert created["original_size"] == len(payload)

    blob_path = vault_service.config.blobs_dir / created["storage_filename"]
    assert blob_path.exists()
    assert payload not in blob_path.read_bytes()

    # Single file verification passes
    verify_ok = vault_service.verify_file(created["id"])
    assert verify_ok["status"] == "VERIFIED"
    assert verify_ok["result"] == "PASSED"

    # Wrong password rejected and logged
    with pytest.raises(AuthVaultError):
        vault_service.decrypt_file(created["id"], password="wrong-password")

    # Valid password decrypts cleanly
    decrypted = vault_service.decrypt_file(created["id"], password="VaultSecret!77")
    assert decrypted.plaintext == payload
    assert decrypted.original_name == "bank_notes.txt"

    # Simulate tampering on disk
    tamper_info = vault_service.simulate_tamper(created["id"])
    assert tamper_info["modified_disk_sha256"] != tamper_info["baseline_ciphertext_sha256"]

    verify_fail = vault_service.verify_file(created["id"])
    assert verify_fail["status"] == "TAMPERED"
    assert verify_fail["result"] == "TAMPERED"

    # Decryption must be blocked once tampered
    with pytest.raises(IntegrityVaultError):
        vault_service.decrypt_file(created["id"], password="VaultSecret!77")

    # Delete securely wipes blob and retains audit trail with NULL file_id
    vault_service.delete_file(created["id"])
    assert not blob_path.exists()
    assert vault_service.db.get_file(created["id"]) is None

    audits = vault_service.db.list_audit_logs(limit=20)
    event_types = [entry["event_type"] for entry in audits]
    assert "UPLOAD" in event_types
    assert "DECRYPT_AUTH_FAIL" in event_types
    assert "DECRYPT_SUCCESS" in event_types
    assert "TAMPER_SIMULATED" in event_types
    assert "VERIFY_FAIL" in event_types
    assert "DELETE" in event_types


def test_missing_blob_detection_and_verify_all(vault_service: VaultService) -> None:
    f1 = vault_service.upload_file(filename="a.txt", payload=b"alpha", password="Password1!")
    f2 = vault_service.upload_file(filename="b.txt", payload=b"bravo", password="Password2!")
    f3 = vault_service.upload_file(filename="c.txt", payload=b"charlie", password="Password3!")

    # Remove f2 blob from disk; tamper f3 on disk
    (vault_service.config.blobs_dir / f2["storage_filename"]).unlink()
    vault_service.simulate_tamper(f3["id"])

    report = vault_service.verify_all()
    assert report["total_scanned"] == 3
    assert report["verified"] == 1
    assert report["missing"] == 1
    assert report["tampered"] == 1

    assert vault_service.db.get_file(f1["id"])["status"] == "VERIFIED"
    assert vault_service.db.get_file(f2["id"])["status"] == "MISSING"
    assert vault_service.db.get_file(f3["id"])["status"] == "TAMPERED"


def test_validation_rejects_short_password_and_oversized_payload(vault_service: VaultService) -> None:
    with pytest.raises(ValidationVaultError):
        vault_service.upload_file(filename="x.txt", payload=b"hi", password="123")

    oversized = b"A" * (vault_service.config.max_file_size_bytes + 1)
    with pytest.raises(ValidationVaultError):
        vault_service.upload_file(filename="huge.bin", payload=oversized, password="ValidPassword123")


def test_search_escapes_sql_like_wildcards(vault_service: VaultService) -> None:
    vault_service.upload_file(filename="100%_report.txt", payload=b"one", password="Password123!")
    vault_service.upload_file(filename="plain_notes.txt", payload=b"two", password="Password123!")

    matches = vault_service.db.list_files(search="%")
    assert [m["original_name"] for m in matches] == ["100%_report.txt"]
