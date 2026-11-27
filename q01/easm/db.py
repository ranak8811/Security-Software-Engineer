"""SQLite persistence for API keys, scans, jobs, findings, rate limits, and idempotency."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_api_key(raw_key: str) -> str:
    """Return the SHA-256 hex digest of an API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


class Database:
    """Thread-safe SQLite wrapper using WAL mode for API + Worker concurrency."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS api_keys (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    key_hash TEXT UNIQUE NOT NULL,
                    created_at TEXT NOT NULL,
                    revoked_at TEXT
                );

                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    tenant_key_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    domains_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    error TEXT
                );

                CREATE TABLE IF NOT EXISTS scan_jobs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    status TEXT NOT NULL,
                    error TEXT,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(id)
                );

                CREATE TABLE IF NOT EXISTS findings (
                    row_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    tenant_key_id TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    check_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    title TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(id)
                );

                CREATE TABLE IF NOT EXISTS idempotency_records (
                    tenant_key_id TEXT NOT NULL,
                    idem_key TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    scan_id TEXT,
                    response_json TEXT,
                    status_code INTEGER,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_key_id, idem_key)
                );

                CREATE TABLE IF NOT EXISTS rate_limits (
                    tenant_key_id TEXT NOT NULL,
                    window_start INTEGER NOT NULL,
                    count INTEGER NOT NULL,
                    PRIMARY KEY (tenant_key_id, window_start)
                );
                """
            )

    # --- API Key Management ---

    def create_api_key(self, name: str) -> tuple[str, str]:
        """Create a new API key, store only its hash, and return (key_id, plaintext_key)."""
        key_id = f"key_{secrets.token_hex(6)}"
        raw_key = f"easm_{secrets.token_urlsafe(24)}"
        key_hash = hash_api_key(raw_key)
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO api_keys (id, name, key_hash, created_at) VALUES (?, ?, ?, ?)",
                (key_id, name, key_hash, _utc_now()),
            )
        return key_id, raw_key

    def revoke_api_key(self, key_id: str) -> bool:
        """Revoke an active API key by ID. Returns True if a key was revoked."""
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (_utc_now(), key_id),
            )
            return cur.rowcount > 0

    def list_api_keys(self) -> list[dict[str, Any]]:
        """List all API keys (metadata only, never hashes or plaintext)."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, name, created_at, revoked_at FROM api_keys ORDER BY created_at DESC"
            ).fetchall()
            return [dict(row) for row in rows]

    def authenticate_key(self, raw_key: str) -> str | None:
        """Verify a plaintext API key and return its key_id if active."""
        candidate_hash = hash_api_key(raw_key)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, key_hash FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL",
                (candidate_hash,),
            ).fetchone()
            if row is None:
                return None
            if hmac.compare_digest(str(row["key_hash"]), candidate_hash):
                return str(row["id"])
        return None

    # --- Rate Limiting ---

    def check_rate_limit(self, tenant_key_id: str, limit_per_min: int) -> tuple[bool, int]:
        """Fixed 60-second window rate limiter. Returns (allowed, retry_after_seconds)."""
        now = int(time.time())
        window_start = now - (now % 60)
        retry_after = max(1, 60 - (now % 60))

        with self._connect() as conn:
            row = conn.execute(
                "SELECT count FROM rate_limits WHERE tenant_key_id = ? AND window_start = ?",
                (tenant_key_id, window_start),
            ).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO rate_limits (tenant_key_id, window_start, count) VALUES (?, ?, 1)",
                    (tenant_key_id, window_start),
                )
                return True, 0
            current = int(row["count"])
            if current >= limit_per_min:
                return False, retry_after
            conn.execute(
                "UPDATE rate_limits SET count = count + 1 WHERE tenant_key_id = ? AND window_start = ?",
                (tenant_key_id, window_start),
            )
            return True, 0

    # --- Idempotency ---

    def check_or_begin_idempotency(
        self,
        tenant_key_id: str,
        idem_key: str,
        request_hash: str,
    ) -> dict[str, Any]:
        """Check idempotency state or insert an in_progress marker."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT request_hash, status, scan_id, response_json, status_code
                FROM idempotency_records
                WHERE tenant_key_id = ? AND idem_key = ?
                """,
                (tenant_key_id, idem_key),
            ).fetchone()
            if row is not None:
                if str(row["request_hash"]) != request_hash:
                    return {"state": "mismatch"}
                if str(row["status"]) == "in_progress":
                    return {"state": "in_progress"}
                return {
                    "state": "replay",
                    "scan_id": str(row["scan_id"]),
                    "response": json.loads(str(row["response_json"])),
                    "status_code": int(row["status_code"]),
                }

            conn.execute(
                """
                INSERT INTO idempotency_records (tenant_key_id, idem_key, request_hash, status, created_at)
                VALUES (?, ?, ?, 'in_progress', ?)
                """,
                (tenant_key_id, idem_key, request_hash, _utc_now()),
            )
            return {"state": "new"}

    def complete_idempotency(
        self,
        tenant_key_id: str,
        idem_key: str,
        scan_id: str,
        response_body: dict[str, Any],
        status_code: int,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE idempotency_records
                SET status = 'completed', scan_id = ?, response_json = ?, status_code = ?
                WHERE tenant_key_id = ? AND idem_key = ?
                """,
                (scan_id, json.dumps(response_body), status_code, tenant_key_id, idem_key),
            )

    def delete_idempotency(self, tenant_key_id: str, idem_key: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM idempotency_records WHERE tenant_key_id = ? AND idem_key = ?",
                (tenant_key_id, idem_key),
            )

    # --- Scans & Jobs ---

    def create_scan(self, tenant_key_id: str, domains: list[str]) -> str:
        """Create a queued scan and one queued job per domain."""
        scan_id = f"scan_{secrets.token_hex(8)}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (id, tenant_key_id, status, domains_json, created_at, updated_at)
                VALUES (?, ?, 'queued', ?, ?, ?)
                """,
                (scan_id, tenant_key_id, json.dumps(domains), now, now),
            )
            for domain in domains:
                conn.execute(
                    """
                    INSERT INTO scan_jobs (scan_id, domain, status, updated_at)
                    VALUES (?, ?, 'queued', ?)
                    """,
                    (scan_id, domain, now),
                )
        return scan_id

    def get_scan_for_tenant(self, scan_id: str, tenant_key_id: str) -> dict[str, Any] | None:
        """Fetch scan status and per-domain progress, strictly scoped to tenant_key_id."""
        with self._connect() as conn:
            scan = conn.execute(
                "SELECT * FROM scans WHERE id = ? AND tenant_key_id = ?",
                (scan_id, tenant_key_id),
            ).fetchone()
            if scan is None:
                return None

            jobs = conn.execute(
                "SELECT domain, status, error, updated_at FROM scan_jobs WHERE scan_id = ? ORDER BY id ASC",
                (scan_id,),
            ).fetchall()
            return {
                "scan_id": str(scan["id"]),
                "status": str(scan["status"]),
                "created_at": str(scan["created_at"]),
                "updated_at": str(scan["updated_at"]),
                "domains": [dict(j) for j in jobs],
            }

    def cancel_scan(self, scan_id: str, tenant_key_id: str) -> bool:
        """Cancel a queued or running scan owned by tenant_key_id."""
        now = _utc_now()
        with self._connect() as conn:
            scan = conn.execute(
                "SELECT status FROM scans WHERE id = ? AND tenant_key_id = ?",
                (scan_id, tenant_key_id),
            ).fetchone()
            if scan is None:
                return False
            if str(scan["status"]) in {"completed", "failed", "cancelled"}:
                return True
            conn.execute(
                "UPDATE scans SET status = 'cancelled', updated_at = ? WHERE id = ?",
                (now, scan_id),
            )
            conn.execute(
                """
                UPDATE scan_jobs SET status = 'cancelled', updated_at = ?
                WHERE scan_id = ? AND status IN ('queued', 'running')
                """,
                (now, scan_id),
            )
            return True

    def list_findings_cursor(
        self,
        scan_id: str,
        tenant_key_id: str,
        severity: str | None = None,
        check: str | None = None,
        domain: str | None = None,
        cursor: int = 0,
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], int | None] | None:
        """Return cursor-paginated findings for a tenant's scan, or None if scan not found."""
        with self._connect() as conn:
            scan = conn.execute(
                "SELECT id FROM scans WHERE id = ? AND tenant_key_id = ?",
                (scan_id, tenant_key_id),
            ).fetchone()
            if scan is None:
                return None

            clauses = ["scan_id = ?", "tenant_key_id = ?", "row_id > ?"]
            params: list[Any] = [scan_id, tenant_key_id, cursor]

            if severity:
                clauses.append("severity = ?")
                params.append(severity)
            if check:
                clauses.append("check_name = ?")
                params.append(check)
            if domain:
                clauses.append("domain = ?")
                params.append(domain)

            where_sql = " AND ".join(clauses)
            params.append(limit + 1)

            rows = conn.execute(
                f"SELECT row_id, domain, payload_json FROM findings WHERE {where_sql} ORDER BY row_id ASC LIMIT ?",
                params,
            ).fetchall()

            has_more = len(rows) > limit
            page_rows = rows[:limit]
            items = [
                {"domain": str(r["domain"]), **json.loads(str(r["payload_json"]))}
                for r in page_rows
            ]
            next_cursor = int(page_rows[-1]["row_id"]) if has_more and page_rows else None
            return items, next_cursor

    def get_latest_domain_findings(
        self,
        domain: str,
        tenant_key_id: str,
    ) -> list[dict[str, Any]]:
        """Return findings from the caller's latest completed scan for a domain."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT scan_id FROM findings
                WHERE domain = ? AND tenant_key_id = ?
                ORDER BY row_id DESC LIMIT 1
                """,
                (domain, tenant_key_id),
            ).fetchone()
            if row is None:
                return []
            latest_scan_id = str(row["scan_id"])
            rows = conn.execute(
                """
                SELECT domain, payload_json FROM findings
                WHERE scan_id = ? AND domain = ? AND tenant_key_id = ?
                ORDER BY row_id ASC
                """,
                (latest_scan_id, domain, tenant_key_id),
            ).fetchall()
            return [
                {"domain": str(r["domain"]), **json.loads(str(r["payload_json"]))}
                for r in rows
            ]

    # --- Worker Operations ---

    def recover_stuck_jobs(self) -> int:
        """Reset any jobs left in 'running' state after a crash back to 'queued'."""
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE scan_jobs SET status = 'queued', updated_at = ? WHERE status = 'running'",
                (now,),
            )
            conn.execute(
                "UPDATE scans SET status = 'queued', updated_at = ? WHERE status = 'running'",
                (now,),
            )
            return cur.rowcount

    def claim_next_queued_job(self) -> dict[str, Any] | None:
        """Atomically pick one queued job and mark it running."""
        now = _utc_now()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT j.id AS job_id, j.scan_id, j.domain, s.tenant_key_id
                FROM scan_jobs j
                JOIN scans s ON s.id = j.scan_id
                WHERE j.status = 'queued' AND s.status IN ('queued', 'running')
                ORDER BY j.id ASC LIMIT 1
                """
            ).fetchone()
            if row is None:
                return None

            job_id = int(row["job_id"])
            scan_id = str(row["scan_id"])
            conn.execute(
                "UPDATE scan_jobs SET status = 'running', updated_at = ? WHERE id = ?",
                (now, job_id),
            )
            conn.execute(
                "UPDATE scans SET status = 'running', updated_at = ? WHERE id = ? AND status = 'queued'",
                (now, scan_id),
            )
            return dict(row)

    def save_job_results(
        self,
        job_id: int,
        scan_id: str,
        tenant_key_id: str,
        domain: str,
        findings: list[dict[str, Any]],
    ) -> None:
        now = _utc_now()
        with self._connect() as conn:
            for item in findings:
                conn.execute(
                    """
                    INSERT INTO findings (
                        scan_id, tenant_key_id, domain, finding_id, check_name,
                        severity, confidence, title, payload_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_id,
                        tenant_key_id,
                        domain,
                        str(item["id"]),
                        str(item["check"]),
                        str(item["severity"]),
                        str(item["confidence"]),
                        str(item["title"]),
                        json.dumps(item),
                        now,
                    ),
                )
            conn.execute(
                "UPDATE scan_jobs SET status = 'completed', updated_at = ? WHERE id = ?",
                (now, job_id),
            )
            self._recompute_scan_status_conn(conn, scan_id, now)

    def fail_job(self, job_id: int, scan_id: str, error: str) -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE scan_jobs SET status = 'failed', error = ?, updated_at = ? WHERE id = ?",
                (error, now, job_id),
            )
            self._recompute_scan_status_conn(conn, scan_id, now)

    def _recompute_scan_status_conn(
        self,
        conn: sqlite3.Connection,
        scan_id: str,
        now: str,
    ) -> None:
        rows = conn.execute(
            "SELECT status FROM scan_jobs WHERE scan_id = ?",
            (scan_id,),
        ).fetchall()
        statuses = {str(r["status"]) for r in rows}
        if "queued" in statuses or "running" in statuses:
            return
        if statuses == {"cancelled"}:
            final_status = "cancelled"
        elif "completed" in statuses:
            final_status = "completed"
        else:
            final_status = "failed"
        conn.execute(
            "UPDATE scans SET status = ?, updated_at = ? WHERE id = ?",
            (final_status, now, scan_id),
        )
