# SecureVault — Encrypted File Vault & Integrity Verifier

A local-first encrypted file storage vault and tamper-detection dashboard built with **Python**, **Flask**, **`cryptography` (AES-256-GCM + PBKDF2-HMAC-SHA256)**, **SQLite**, and a responsive **HTML/CSS/JS** web interface.

---

## Key Capabilities

- **Authenticated Encryption at Rest (`AES-256-GCM`)**: Every uploaded file is sealed into a self-describing `SFV1` binary container with its own random 128-bit salt, 96-bit GCM nonce, and 16-byte authentication tag.
- **Per-File Key Derivation (`PBKDF2-HMAC-SHA256`)**: Keys are derived on demand from the user's passphrase (`600,000` iterations by default). Passwords and derived keys are never written to disk or SQLite.
- **Metadata Binding via AAD**: AES-GCM Associated Authenticated Data binds each ciphertext to its `file_id`, sanitized filename, and `plaintext_sha256` to prevent file-swap attacks.
- **Dual SHA-256 Integrity Verification**:
  - `ciphertext_sha256` allows one-click or batch integrity verification of `.vault` blobs on disk **without requiring the user's password**.
  - `plaintext_sha256` verifies exact payload integrity after decryption.
- **Normalized SQLite Schema (`WAL` + Foreign Keys)**:
  - `vault_files`: Core file metadata, cryptographic telemetry, and integrity status (`VERIFIED`, `TAMPERED`, `MISSING`).
  - `vault_file_tags`: Normalized many-to-one category tags (`ON DELETE CASCADE`).
  - `integrity_checks`: Historical verification runs (`UPLOAD_INIT`, `SCAN_SINGLE`, `SCAN_ALL`, `DECRYPT_CHECK`).
  - `audit_logs`: Immutable security event log (`UPLOAD`, `VERIFY_PASS`, `VERIFY_FAIL`, `DECRYPT_SUCCESS`, `DECRYPT_AUTH_FAIL`, `TAMPER_SIMULATED`, `DELETE`) retained even after file deletion.
- **Web Dashboard & Security Lab**:
  - Drag-and-drop upload with passphrase strength meter and confirmation check.
  - Real-time search (with SQL `LIKE` wildcard escaping), status filters, tag filtering, and sorting.
  - Cryptographic telemetry inspector with a built-in **1-Bit Disk Tamper Simulator** to demonstrate live SHA-256 & AES-GCM tamper detection.
  - Secure zero-overwrite blob deletion and `Cache-Control: no-store` response headers.

---

## Project Structure

```text
secure-file-vault/
├── app.py                  # Flask application factory & CLI entrypoint
├── requirements.txt        # Python dependencies (Flask, cryptography, pytest)
├── vault/
│   ├── config.py           # VaultConfig (paths, PBKDF2 rounds, size limits, SFV1 header constants)
│   ├── crypto.py           # SFV1 container packer, AES-256-GCM, PBKDF2-HMAC-SHA256, SHA-256
│   ├── db.py               # Normalized SQLite schema, WAL mode, indexed queries
│   ├── service.py          # Atomic writes, path containment, verify/decrypt/tamper workflows
│   └── routes.py           # Flask routes and JSON REST API
├── templates/
│   └── index.html          # Dashboard UI
├── static/
│   ├── css/styles.css      # Security console dark theme
│   └── js/app.js           # Client state, upload, decrypt download, inspector & audit UI
└── tests/
    ├── conftest.py
    ├── test_crypto.py
    ├── test_service.py
    └── test_api.py
```

---

## `SFV1` Encrypted Binary Container Format

| Offset | Length | Field | Description |
| --- | --- | --- | --- |
| `0` | 4 bytes | `magic` | Fixed ASCII signature `SFV1` |
| `4` | 1 byte | `version` | Format version (`1`) |
| `5` | 1 byte | `kdf_id` | Key derivation ID (`1` = PBKDF2-HMAC-SHA256) |
| `6` | 4 bytes | `iterations` | Big-endian uint32 KDF iteration count |
| `10` | 16 bytes | `salt` | Random per-file CSPRNG salt |
| `26` | 12 bytes | `nonce` | Random 96-bit AES-GCM nonce |
| `38` | N + 16 bytes | `ciphertext \|\| tag` | AES-256-GCM encrypted bytes + 128-bit auth tag |

Associated Authenticated Data (AAD): `SFV1|<file_id>|<original_name>|<plaintext_sha256>`.

---

## Quick Start

### 1. Create / Activate Environment & Install Dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Run the Web Dashboard

```powershell
python app.py --host 127.0.0.1 --port 5050
```

Then open `http://127.0.0.1:5050` in your browser.

Optional environment variables:
- `VAULT_DATA_DIR`: Override storage location for `vault.db` and encrypted `blobs/` (defaults to `./vault_data`).
- `VAULT_MAX_FILE_MB`: Maximum upload size in MiB (default: `50`).
- `VAULT_PBKDF2_ITERATIONS`: PBKDF2 iteration count (default: `600000`).

### 3. Run the Automated Test Suite

```powershell
pytest -v
```

---

## REST API Overview

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Health status & cryptographic policy parameters |
| `GET` | `/api/stats` | Aggregated KPI counts, storage bytes, and tag counts |
| `GET` | `/api/files` | List/filter/search encrypted vault files |
| `GET` | `/api/files/<id>` | Detailed file telemetry, check timeline, and audit history |
| `POST` | `/api/files` | Encrypt and store an uploaded file (`multipart/form-data`) |
| `POST` | `/api/files/<id>/verify` | Verify on-disk existence, `SFV1` header, size, and SHA-256 |
| `POST` | `/api/verify-all` | Run integrity scan across all vault files |
| `POST` | `/api/files/<id>/decrypt` | Verify integrity, authenticate passphrase, and download file |
| `POST` | `/api/files/<id>/simulate-tamper` | Flip 1 bit on disk for live integrity verification testing |
| `DELETE` | `/api/files/<id>` | Zero-overwrite blob and delete metadata (retains `DELETE` audit log) |
| `GET` | `/api/integrity-checks` | Recent integrity verification runs |
| `GET` | `/api/audit-logs` | Recent security audit events |
