"""Normalized SQLite persistence layer for vault metadata, checks, and audits."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS vault_files (
    id TEXT PRIMARY KEY,
    original_name TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    original_size INTEGER NOT NULL CHECK (original_size >= 0),
    encrypted_size INTEGER NOT NULL CHECK (encrypted_size >= 0),
    storage_filename TEXT NOT NULL UNIQUE,
    plaintext_sha256 TEXT NOT NULL,
    ciphertext_sha256 TEXT NOT NULL,
    cipher_algorithm TEXT NOT NULL DEFAULT 'AES-256-GCM',
    kdf_algorithm TEXT NOT NULL DEFAULT 'PBKDF2-HMAC-SHA256',
    kdf_iterations INTEGER NOT NULL,
    salt_hex TEXT NOT NULL,
    nonce_hex TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'VERIFIED'
        CHECK (status IN ('VERIFIED', 'TAMPERED', 'MISSING')),
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    last_verified_at TEXT,
    last_decrypted_at TEXT
);

CREATE TABLE IF NOT EXISTS vault_file_tags (
    file_id TEXT NOT NULL,
    tag TEXT NOT NULL,
    PRIMARY KEY (file_id, tag),
    FOREIGN KEY (file_id) REFERENCES vault_files (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS integrity_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id TEXT NOT NULL,
    check_type TEXT NOT NULL
        CHECK (check_type IN ('UPLOAD_INIT', 'SCAN_SINGLE', 'SCAN_ALL', 'DECRYPT_CHECK')),
    result TEXT NOT NULL
        CHECK (result IN ('PASSED', 'TAMPERED', 'MISSING')),
    expected_sha256 TEXT NOT NULL,
    actual_sha256 TEXT,
    details TEXT NOT NULL DEFAULT '',
    checked_at TEXT NOT NULL,
    FOREIGN KEY (file_id) REFERENCES vault_files (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id TEXT,
    file_name_snapshot TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (
        event_type IN (
            'UPLOAD',
            'VERIFY_PASS',
            'VERIFY_FAIL',
            'DECRYPT_SUCCESS',
            'DECRYPT_AUTH_FAIL',
            'TAMPER_SIMULATED',
            'DELETE'
        )
    ),
    severity TEXT NOT NULL CHECK (severity IN ('INFO', 'WARNING', 'CRITICAL')),
    message TEXT NOT NULL,
    client_ip TEXT NOT NULL DEFAULT '127.0.0.1',
    created_at TEXT NOT NULL,
    FOREIGN KEY (file_id) REFERENCES vault_files (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_vault_files_status ON vault_files (status);
CREATE INDEX IF NOT EXISTS idx_vault_files_created_at ON vault_files (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_vault_file_tags_tag ON vault_file_tags (tag);
CREATE INDEX IF NOT EXISTS idx_integrity_checks_file_id ON integrity_checks (file_id, checked_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_file_id ON audit_logs (file_id, created_at DESC);
"""

SORT_CLAUSES = {
    "newest": "f.created_at DESC, f.original_name ASC",
    "oldest": "f.created_at ASC, f.original_name ASC",
    "name_asc": "LOWER(f.original_name) ASC, f.created_at DESC",
    "name_desc": "LOWER(f.original_name) DESC, f.created_at DESC",
    "size_desc": "f.original_size DESC, f.created_at DESC",
    "size_asc": "f.original_size ASC, f.created_at DESC",
}


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class VaultDatabase:
    """SQLite persistence helper enforcing WAL mode and foreign key constraints."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Open a transactional SQLite connection with foreign keys enabled."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        """Create tables and indexes if they do not exist."""
        with self.connection() as conn:
            conn.executescript(SCHEMA_SQL)

    def insert_file(
        self,
        *,
        file_record: dict[str, Any],
        tags: list[str],
        client_ip: str = "127.0.0.1",
    ) -> dict[str, Any]:
        """Insert a newly encrypted file, its tags, initial check, and audit log."""
        now = file_record["created_at"]
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO vault_files (
                    id, original_name, mime_type, original_size, encrypted_size,
                    storage_filename, plaintext_sha256, ciphertext_sha256,
                    cipher_algorithm, kdf_algorithm, kdf_iterations,
                    salt_hex, nonce_hex, status, notes, created_at, last_verified_at
                ) VALUES (
                    :id, :original_name, :mime_type, :original_size, :encrypted_size,
                    :storage_filename, :plaintext_sha256, :ciphertext_sha256,
                    :cipher_algorithm, :kdf_algorithm, :kdf_iterations,
                    :salt_hex, :nonce_hex, :status, :notes, :created_at, :last_verified_at
                )
                """,
                file_record,
            )

            if tags:
                conn.executemany(
                    "INSERT INTO vault_file_tags (file_id, tag) VALUES (?, ?)",
                    [(file_record["id"], tag) for tag in tags],
                )

            conn.execute(
                """
                INSERT INTO integrity_checks (
                    file_id, check_type, result, expected_sha256, actual_sha256, details, checked_at
                ) VALUES (?, 'UPLOAD_INIT', 'PASSED', ?, ?, ?, ?)
                """,
                (
                    file_record["id"],
                    file_record["ciphertext_sha256"],
                    file_record["ciphertext_sha256"],
                    "Initial AES-256-GCM encryption and SHA-256 seal verified.",
                    now,
                ),
            )

            conn.execute(
                """
                INSERT INTO audit_logs (
                    file_id, file_name_snapshot, event_type, severity, message, client_ip, created_at
                ) VALUES (?, ?, 'UPLOAD', 'INFO', ?, ?, ?)
                """,
                (
                    file_record["id"],
                    file_record["original_name"],
                    f"Encrypted '{file_record['original_name']}' ({file_record['original_size']} bytes) using AES-256-GCM.",
                    client_ip,
                    now,
                ),
            )

        return self.get_file(file_record["id"])  # type: ignore[return-value]

    def _attach_tags(
        self,
        conn: sqlite3.Connection,
        rows: list[sqlite3.Row],
    ) -> list[dict[str, Any]]:
        if not rows:
            return []
        file_ids = [row["id"] for row in rows]
        placeholders = ",".join("?" for _ in file_ids)
        tag_rows = conn.execute(
            f"SELECT file_id, tag FROM vault_file_tags WHERE file_id IN ({placeholders}) ORDER BY tag ASC",
            file_ids,
        ).fetchall()
        tags_by_id: dict[str, list[str]] = {fid: [] for fid in file_ids}
        for trow in tag_rows:
            tags_by_id[trow["file_id"]].append(trow["tag"])

        result: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["tags"] = tags_by_id.get(item["id"], [])
            result.append(item)
        return result

    def list_files(
        self,
        *,
        search: str = "",
        status: str = "ALL",
        tag: str = "ALL",
        sort: str = "newest",
    ) -> list[dict[str, Any]]:
        """List stored vault files with optional search, status, tag, and sort."""
        clauses: list[str] = []
        params: list[Any] = []

        cleaned_search = search.strip()
        if cleaned_search:
            like = f"%{_escape_like(cleaned_search)}%"
            clauses.append(
                "(f.original_name LIKE ? ESCAPE '\\' OR f.notes LIKE ? ESCAPE '\\' OR f.plaintext_sha256 LIKE ? ESCAPE '\\')"
            )
            params.extend([like, like, like])

        if status and status != "ALL":
            clauses.append("f.status = ?")
            params.append(status)

        if tag and tag != "ALL":
            clauses.append(
                "EXISTS (SELECT 1 FROM vault_file_tags t WHERE t.file_id = f.id AND t.tag = ?)"
            )
            params.append(tag.lower())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        order_sql = SORT_CLAUSES.get(sort, SORT_CLAUSES["newest"])

        with self.connection() as conn:
            rows = conn.execute(
                f"SELECT f.* FROM vault_files f {where_sql} ORDER BY {order_sql}",
                params,
            ).fetchall()
            return self._attach_tags(conn, rows)

    def get_file(self, file_id: str) -> dict[str, Any] | None:
        """Fetch a single file record with tags, or None if not found."""
        with self.connection() as conn:
            row = conn.execute(
                "SELECT * FROM vault_files WHERE id = ?",
                (file_id,),
            ).fetchone()
            if row is None:
                return None
            return self._attach_tags(conn, [row])[0]

    def get_file_details(self, file_id: str) -> dict[str, Any] | None:
        """Fetch file record along with recent integrity checks and audit logs."""
        with self.connection() as conn:
            row = conn.execute(
                "SELECT * FROM vault_files WHERE id = ?",
                (file_id,),
            ).fetchone()
            if row is None:
                return None
            file_dict = self._attach_tags(conn, [row])[0]
            checks = conn.execute(
                """
                SELECT id, check_type, result, expected_sha256, actual_sha256, details, checked_at
                FROM integrity_checks
                WHERE file_id = ?
                ORDER BY checked_at DESC, id DESC
                LIMIT 25
                """,
                (file_id,),
            ).fetchall()
            audits = conn.execute(
                """
                SELECT id, event_type, severity, message, client_ip, created_at
                FROM audit_logs
                WHERE file_id = ?
                ORDER BY created_at DESC, id DESC
                LIMIT 25
                """,
                (file_id,),
            ).fetchall()
            file_dict["integrity_checks"] = [dict(c) for c in checks]
            file_dict["audit_logs"] = [dict(a) for a in audits]
            return file_dict

    def record_integrity_check(
        self,
        *,
        file_id: str,
        file_name: str,
        new_status: str,
        check_type: str,
        result: str,
        expected_sha256: str,
        actual_sha256: str | None,
        details: str,
        audit_event_type: str,
        audit_severity: str,
        audit_message: str,
        client_ip: str = "127.0.0.1",
    ) -> str:
        """Atomically update file status, record check row, and append audit entry."""
        now = utc_now_iso()
        with self.connection() as conn:
            conn.execute(
                "UPDATE vault_files SET status = ?, last_verified_at = ? WHERE id = ?",
                (new_status, now, file_id),
            )
            conn.execute(
                """
                INSERT INTO integrity_checks (
                    file_id, check_type, result, expected_sha256, actual_sha256, details, checked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (file_id, check_type, result, expected_sha256, actual_sha256, details, now),
            )
            conn.execute(
                """
                INSERT INTO audit_logs (
                    file_id, file_name_snapshot, event_type, severity, message, client_ip, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (file_id, file_name, audit_event_type, audit_severity, audit_message, client_ip, now),
            )
        return now

    def mark_decrypted(
        self,
        *,
        file_id: str,
        file_name: str,
        client_ip: str = "127.0.0.1",
    ) -> str:
        """Update ``last_decrypted_at`` and append a ``DECRYPT_SUCCESS`` audit entry."""
        now = utc_now_iso()
        with self.connection() as conn:
            conn.execute(
                "UPDATE vault_files SET last_decrypted_at = ? WHERE id = ?",
                (now, file_id),
            )
            conn.execute(
                """
                INSERT INTO audit_logs (
                    file_id, file_name_snapshot, event_type, severity, message, client_ip, created_at
                ) VALUES (?, ?, 'DECRYPT_SUCCESS', 'INFO', ?, ?, ?)
                """,
                (
                    file_id,
                    file_name,
                    f"Decrypted and verified SHA-256 integrity for '{file_name}'.",
                    client_ip,
                    now,
                ),
            )
        return now

    def record_audit_event(
        self,
        *,
        file_id: str | None,
        file_name_snapshot: str,
        event_type: str,
        severity: str,
        message: str,
        client_ip: str = "127.0.0.1",
    ) -> str:
        """Append an audit log entry."""
        now = utc_now_iso()
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    file_id, file_name_snapshot, event_type, severity, message, client_ip, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (file_id, file_name_snapshot, event_type, severity, message, client_ip, now),
            )
        return now

    def delete_file(
        self,
        *,
        file_id: str,
        file_name_snapshot: str,
        client_ip: str = "127.0.0.1",
    ) -> None:
        """Delete file metadata (cascading checks/tags) while preserving audit trail."""
        now = utc_now_iso()
        with self.connection() as conn:
            conn.execute("DELETE FROM vault_files WHERE id = ?", (file_id,))
            conn.execute(
                """
                INSERT INTO audit_logs (
                    file_id, file_name_snapshot, event_type, severity, message, client_ip, created_at
                ) VALUES (NULL, ?, 'DELETE', 'WARNING', ?, ?, ?)
                """,
                (
                    file_name_snapshot,
                    f"Removed '{file_name_snapshot}' and purged its encrypted vault blob.",
                    client_ip,
                    now,
                ),
            )

    def get_stats(self) -> dict[str, Any]:
        """Return aggregated dashboard KPIs and tag breakdown."""
        with self.connection() as conn:
            summary = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_files,
                    COALESCE(SUM(CASE WHEN status = 'VERIFIED' THEN 1 ELSE 0 END), 0) AS verified_count,
                    COALESCE(SUM(CASE WHEN status = 'TAMPERED' THEN 1 ELSE 0 END), 0) AS tampered_count,
                    COALESCE(SUM(CASE WHEN status = 'MISSING' THEN 1 ELSE 0 END), 0) AS missing_count,
                    COALESCE(SUM(original_size), 0) AS total_original_bytes,
                    COALESCE(SUM(encrypted_size), 0) AS total_encrypted_bytes,
                    MAX(last_verified_at) AS last_scan_at
                FROM vault_files
                """
            ).fetchone()

            checks_count = conn.execute(
                "SELECT COUNT(*) AS cnt FROM integrity_checks"
            ).fetchone()["cnt"]

            alert_count = conn.execute(
                "SELECT COUNT(*) AS cnt FROM audit_logs WHERE severity IN ('WARNING', 'CRITICAL')"
            ).fetchone()["cnt"]

            tag_rows = conn.execute(
                """
                SELECT tag, COUNT(*) AS count
                FROM vault_file_tags
                GROUP BY tag
                ORDER BY count DESC, tag ASC
                """
            ).fetchall()

            return {
                "total_files": summary["total_files"],
                "verified_count": summary["verified_count"],
                "tampered_count": summary["tampered_count"],
                "missing_count": summary["missing_count"],
                "total_original_bytes": summary["total_original_bytes"],
                "total_encrypted_bytes": summary["total_encrypted_bytes"],
                "last_scan_at": summary["last_scan_at"],
                "total_checks": checks_count,
                "alert_count": alert_count,
                "tags": [{"tag": r["tag"], "count": r["count"]} for r in tag_rows],
            }

    def list_audit_logs(
        self,
        *,
        limit: int = 50,
        severity: str = "ALL",
    ) -> list[dict[str, Any]]:
        """List recent audit events with optional severity filter."""
        safe_limit = max(1, min(limit, 200))
        with self.connection() as conn:
            if severity and severity != "ALL":
                rows = conn.execute(
                    """
                    SELECT id, file_id, file_name_snapshot, event_type, severity, message, client_ip, created_at
                    FROM audit_logs
                    WHERE severity = ?
                    ORDER BY created_at DESC, id DESC
                    LIMIT ?
                    """,
                    (severity, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, file_id, file_name_snapshot, event_type, severity, message, client_ip, created_at
                    FROM audit_logs
                    ORDER BY created_at DESC, id DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def list_integrity_checks(
        self,
        *,
        limit: int = 50,
        file_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List recent integrity verification runs joined with file names."""
        safe_limit = max(1, min(limit, 200))
        with self.connection() as conn:
            if file_id:
                rows = conn.execute(
                    """
                    SELECT c.id, c.file_id, f.original_name, c.check_type, c.result,
                           c.expected_sha256, c.actual_sha256, c.details, c.checked_at
                    FROM integrity_checks c
                    JOIN vault_files f ON f.id = c.file_id
                    WHERE c.file_id = ?
                    ORDER BY c.checked_at DESC, c.id DESC
                    LIMIT ?
                    """,
                    (file_id, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT c.id, c.file_id, f.original_name, c.check_type, c.result,
                           c.expected_sha256, c.actual_sha256, c.details, c.checked_at
                    FROM integrity_checks c
                    JOIN vault_files f ON f.id = c.file_id
                    ORDER BY c.checked_at DESC, c.id DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()
            return [dict(r) for r in rows]
