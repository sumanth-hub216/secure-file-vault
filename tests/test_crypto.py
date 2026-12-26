"""Unit tests for AES-256-GCM encryption, PBKDF2 key derivation, and SHA-256 checks."""

from __future__ import annotations

import pytest

from vault.config import VaultConfig
from vault.crypto import (
    InvalidPasswordError,
    InvalidVaultFormatError,
    TamperDetectedError,
    decrypt_bytes,
    encrypt_bytes,
    inspect_vault_blob,
    sha256_bytes,
)


@pytest.mark.parametrize(
    ("filename", "payload"),
    [
        ("secret.txt", b"Top-secret credentials and API tokens."),
        ("empty.dat", b""),
        ("binary.bin", bytes(range(256)) * 64),
        ("résumé_秘密.pdf", b"%PDF-1.7 unicode filename payload"),
    ],
)
def test_encrypt_decrypt_round_trip(
    vault_config: VaultConfig,
    filename: str,
    payload: bytes,
) -> None:
    enc = encrypt_bytes(
        plaintext=payload,
        password="Correct-Horse-Battery-99!",
        file_id="file-uuid-1234",
        original_name=filename,
        config=vault_config,
    )
    assert enc.plaintext_sha256 == sha256_bytes(payload)
    assert enc.ciphertext_sha256 == sha256_bytes(enc.blob_bytes)
    assert enc.encrypted_size == len(enc.blob_bytes)

    header = inspect_vault_blob(enc.blob_bytes, config=vault_config)
    assert header.magic == b"SFV1"
    assert header.iterations == vault_config.pbkdf2_iterations

    decrypted = decrypt_bytes(
        blob_bytes=enc.blob_bytes,
        password="Correct-Horse-Battery-99!",
        file_id="file-uuid-1234",
        original_name=filename,
        expected_plaintext_sha256=enc.plaintext_sha256,
        expected_ciphertext_sha256=enc.ciphertext_sha256,
        config=vault_config,
    )
    assert decrypted == payload


def test_unique_salt_and_nonce_per_encryption(vault_config: VaultConfig) -> None:
    first = encrypt_bytes(b"same-data", "StrongPass!1", "id-1", "a.txt", vault_config)
    second = encrypt_bytes(b"same-data", "StrongPass!1", "id-1", "a.txt", vault_config)

    assert first.salt_hex != second.salt_hex
    assert first.nonce_hex != second.nonce_hex
    assert first.blob_bytes != second.blob_bytes


def test_wrong_password_rejected(vault_config: VaultConfig) -> None:
    enc = encrypt_bytes(b"confidential", "RightPass123", "id-2", "doc.txt", vault_config)

    with pytest.raises(InvalidPasswordError):
        decrypt_bytes(
            blob_bytes=enc.blob_bytes,
            password="WrongPass123",
            file_id="id-2",
            original_name="doc.txt",
            expected_plaintext_sha256=enc.plaintext_sha256,
            expected_ciphertext_sha256=enc.ciphertext_sha256,
            config=vault_config,
        )


def test_ciphertext_tamper_detected_before_decrypt(vault_config: VaultConfig) -> None:
    enc = encrypt_bytes(b"sensitive payload", "VaultPass!22", "id-3", "data.json", vault_config)
    tampered = bytearray(enc.blob_bytes)
    tampered[-1] ^= 0x01

    with pytest.raises(TamperDetectedError):
        decrypt_bytes(
            blob_bytes=bytes(tampered),
            password="VaultPass!22",
            file_id="id-3",
            original_name="data.json",
            expected_plaintext_sha256=enc.plaintext_sha256,
            expected_ciphertext_sha256=enc.ciphertext_sha256,
            config=vault_config,
        )


def test_aad_metadata_binding_prevents_file_swap(vault_config: VaultConfig) -> None:
    enc = encrypt_bytes(b"wallet seed", "SeedPass!99", "id-alpha", "seed.txt", vault_config)

    with pytest.raises(InvalidPasswordError):
        decrypt_bytes(
            blob_bytes=enc.blob_bytes,
            password="SeedPass!99",
            file_id="id-alpha",
            original_name="renamed-seed.txt",
            expected_plaintext_sha256=enc.plaintext_sha256,
            expected_ciphertext_sha256=enc.ciphertext_sha256,
            config=vault_config,
        )


def test_invalid_magic_header_and_truncation_rejected(vault_config: VaultConfig) -> None:
    with pytest.raises(InvalidVaultFormatError):
        inspect_vault_blob(b"short", config=vault_config)

    enc = encrypt_bytes(b"abc", "Pass12345", "id-4", "x.txt", vault_config)
    bad_magic = b"BAD!" + enc.blob_bytes[4:]
    with pytest.raises(InvalidVaultFormatError):
        inspect_vault_blob(bad_magic, config=vault_config)
