"""Cryptographic primitives for AES-256-GCM encryption and SHA-256 integrity."""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from vault.config import VaultConfig

HEADER_STRUCT = struct.Struct("!4sBBI")
MIN_ITERATIONS = 100_000
GCM_TAG_BYTES = 16


class VaultCryptoError(Exception):
    """Base error for cryptographic or integrity failures."""


class InvalidVaultFormatError(VaultCryptoError):
    """Raised when an encrypted vault blob does not match the SFV1 container."""


class TamperDetectedError(VaultCryptoError):
    """Raised when ciphertext or plaintext fails SHA-256 integrity checks."""


class InvalidPasswordError(VaultCryptoError):
    """Raised when AES-GCM authentication fails due to an invalid password."""


@dataclass(frozen=True)
class VaultBlobHeader:
    """Parsed header metadata from an SFV1 binary payload."""

    magic: bytes
    version: int
    kdf_id: int
    iterations: int
    salt: bytes
    nonce: bytes
    ciphertext_offset: int
    ciphertext_size: int


@dataclass(frozen=True)
class EncryptionResult:
    """Output produced by encrypting a file payload."""

    blob_bytes: bytes
    plaintext_sha256: str
    ciphertext_sha256: str
    salt_hex: str
    nonce_hex: str
    iterations: int
    encrypted_size: int


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, chunk_size: int = 65_536) -> str:
    """Stream-compute lowercase hexadecimal SHA-256 digest for ``path``."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def build_associated_data(
    file_id: str,
    original_name: str,
    plaintext_sha256: str,
) -> bytes:
    """Build deterministic AAD binding AES-GCM ciphertext to file metadata."""
    return f"SFV1|{file_id}|{original_name}|{plaintext_sha256}".encode("utf-8")


def derive_aes_key(password: str, salt: bytes, iterations: int) -> bytes:
    """Derive a 256-bit AES key from ``password`` using PBKDF2-HMAC-SHA256."""
    if not password:
        raise ValueError("Encryption password must not be empty.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def inspect_vault_blob(
    blob_bytes: bytes,
    config: VaultConfig | None = None,
) -> VaultBlobHeader:
    """Parse and validate an SFV1 encrypted blob header without decrypting."""
    cfg = config or VaultConfig.from_base_dir()
    prefix_size = HEADER_STRUCT.size + cfg.salt_bytes + cfg.nonce_bytes
    min_size = prefix_size + GCM_TAG_BYTES

    if len(blob_bytes) < min_size:
        raise InvalidVaultFormatError(
            f"Vault payload is truncated ({len(blob_bytes)} bytes; expected >= {min_size})."
        )

    magic, version, kdf_id, iterations = HEADER_STRUCT.unpack_from(blob_bytes, 0)
    if magic != cfg.magic_header:
        raise InvalidVaultFormatError("Invalid vault magic header; payload may be corrupted.")
    if version != cfg.format_version:
        raise InvalidVaultFormatError(f"Unsupported vault format version: {version}.")
    if kdf_id != cfg.kdf_id_pbkdf2_sha256:
        raise InvalidVaultFormatError(f"Unsupported KDF identifier: {kdf_id}.")
    if iterations < MIN_ITERATIONS:
        raise InvalidVaultFormatError(f"KDF iteration count below policy minimum: {iterations}.")

    salt_start = HEADER_STRUCT.size
    salt_end = salt_start + cfg.salt_bytes
    nonce_end = salt_end + cfg.nonce_bytes

    return VaultBlobHeader(
        magic=magic,
        version=version,
        kdf_id=kdf_id,
        iterations=iterations,
        salt=blob_bytes[salt_start:salt_end],
        nonce=blob_bytes[salt_end:nonce_end],
        ciphertext_offset=nonce_end,
        ciphertext_size=len(blob_bytes) - nonce_end,
    )


def encrypt_bytes(
    plaintext: bytes,
    password: str,
    file_id: str,
    original_name: str,
    config: VaultConfig | None = None,
) -> EncryptionResult:
    """Encrypt ``plaintext`` into an authenticated SFV1 AES-256-GCM container."""
    cfg = config or VaultConfig.from_base_dir()
    plaintext_sha256 = sha256_bytes(plaintext)
    salt = os.urandom(cfg.salt_bytes)
    nonce = os.urandom(cfg.nonce_bytes)
    key = derive_aes_key(password, salt, cfg.pbkdf2_iterations)

    aad = build_associated_data(file_id, original_name, plaintext_sha256)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)

    header = HEADER_STRUCT.pack(
        cfg.magic_header,
        cfg.format_version,
        cfg.kdf_id_pbkdf2_sha256,
        cfg.pbkdf2_iterations,
    )
    blob_bytes = b"".join((header, salt, nonce, ciphertext))
    ciphertext_sha256 = sha256_bytes(blob_bytes)

    return EncryptionResult(
        blob_bytes=blob_bytes,
        plaintext_sha256=plaintext_sha256,
        ciphertext_sha256=ciphertext_sha256,
        salt_hex=salt.hex(),
        nonce_hex=nonce.hex(),
        iterations=cfg.pbkdf2_iterations,
        encrypted_size=len(blob_bytes),
    )


def decrypt_bytes(
    blob_bytes: bytes,
    password: str,
    file_id: str,
    original_name: str,
    expected_plaintext_sha256: str,
    expected_ciphertext_sha256: str | None = None,
    config: VaultConfig | None = None,
) -> bytes:
    """Verify integrity and decrypt an SFV1 AES-256-GCM container."""
    if expected_ciphertext_sha256 is not None:
        actual_ciphertext_sha256 = sha256_bytes(blob_bytes)
        if not hmac.compare_digest(actual_ciphertext_sha256, expected_ciphertext_sha256):
            raise TamperDetectedError(
                "Encrypted file failed SHA-256 integrity check before decryption."
            )

    header = inspect_vault_blob(blob_bytes, config=config)
    key = derive_aes_key(password, header.salt, header.iterations)
    aad = build_associated_data(file_id, original_name, expected_plaintext_sha256)
    ciphertext = blob_bytes[header.ciphertext_offset :]

    try:
        plaintext = AESGCM(key).decrypt(header.nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise InvalidPasswordError(
            "Decryption failed: incorrect password or corrupted authentication tag."
        ) from exc

    actual_plaintext_sha256 = sha256_bytes(plaintext)
    if not hmac.compare_digest(actual_plaintext_sha256, expected_plaintext_sha256):
        raise TamperDetectedError(
            "Decrypted payload failed plaintext SHA-256 verification."
        )

    return plaintext
