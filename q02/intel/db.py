"""SQLite persistence for raw landing zone, holding_pen, CVEs, samples, and runs."""

from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from intel.models import (
    LoadStats,
    NormalizedSample,
    QuarantinedRecord,
    RawBatch,
    RunReport,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class IntelDatabase:
    """Thread-safe SQLite store with transactional checkpoints."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS raw_responses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    cve_id TEXT NOT NULL,
                    request_params_json TEXT NOT NULL,
                    fetched_at TEXT NOT NULL,
                    raw_payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS holding_pen (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    cve_id TEXT NOT NULL,
                    raw_id INTEGER,
                    raw_record_json TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    quarantined_at TEXT NOT NULL,
                    FOREIGN KEY (raw_id) REFERENCES raw_responses(id)
                );

                CREATE TABLE IF NOT EXISTS cves (
                    cve_id TEXT PRIMARY KEY,
                    watermark_first_seen TEXT,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS samples (
                    sha256 TEXT PRIMARY KEY,
                    file_type TEXT NOT NULL,
                    signature TEXT,
                    tags_json TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT,
                    raw_id INTEGER,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS cve_samples (
                    cve_id TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    PRIMARY KEY (cve_id, sha256),
                    FOREIGN KEY (cve_id) REFERENCES cves(cve_id),
                    FOREIGN KEY (sha256) REFERENCES samples(sha256)
                );

                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    mode TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    status TEXT NOT NULL,
                    fetched INTEGER NOT NULL DEFAULT 0,
                    valid INTEGER NOT NULL DEFAULT 0,
                    quarantined INTEGER NOT NULL DEFAULT 0,
                    inserted INTEGER NOT NULL DEFAULT 0,
                    updated INTEGER NOT NULL DEFAULT 0,
                    unchanged INTEGER NOT NULL DEFAULT 0
                );
                """
            )

    def save_raw_response(self, batch: RawBatch) -> int:
        """Persist raw API response unchanged before any transformation."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO raw_responses (cve_id, request_params_json, fetched_at, raw_payload_json)
                VALUES (?, ?, ?, ?)
                """,
                (
                    batch.cve_id,
                    json.dumps(batch.request_params, sort_keys=True),
                    batch.fetched_at,
                    json.dumps(batch.raw_payload),
                ),
            )
            return int(cur.lastrowid or 0)

    def list_raw_responses(self, cve_id: str | None = None) -> list[RawBatch]:
        """Load stored raw responses for offline re-transformation."""
        with self._connect() as conn:
            if cve_id:
                rows = conn.execute(
                    "SELECT * FROM raw_responses WHERE cve_id = ? ORDER BY id ASC",
                    (cve_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM raw_responses ORDER BY id ASC").fetchall()
            return [
                RawBatch(
                    raw_id=int(r["id"]),
                    cve_id=str(r["cve_id"]),
                    request_params=json.loads(str(r["request_params_json"])),
                    fetched_at=str(r["fetched_at"]),
                    raw_payload=json.loads(str(r["raw_payload_json"])),
                )
                for r in rows
            ]

    def get_cve_watermark(self, cve_id: str) -> str | None:
        """Return the last committed first_seen watermark for a CVE."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT watermark_first_seen FROM cves WHERE cve_id = ?",
                (cve_id,),
            ).fetchone()
            if row is None or row["watermark_first_seen"] is None:
                return None
            return str(row["watermark_first_seen"])

    def commit_cve_batch(
        self,
        cve_id: str,
        samples: list[NormalizedSample],
        quarantined: list[QuarantinedRecord],
        new_watermark: str | None,
    ) -> LoadStats:
        """Atomically persist quarantined records, samples, links, and watermark."""
        now = _utc_now()
        inserted = 0
        updated = 0
        unchanged = 0

        with self._connect() as conn:
            # Ensure CVE row exists
            existing_cve = conn.execute(
                "SELECT watermark_first_seen FROM cves WHERE cve_id = ?",
                (cve_id,),
            ).fetchone()
            if existing_cve is None:
                conn.execute(
                    "INSERT INTO cves (cve_id, watermark_first_seen, updated_at) VALUES (?, ?, ?)",
                    (cve_id, new_watermark, now),
                )

            # Save invalid records into holding_pen
            for q in quarantined:
                conn.execute(
                    """
                    INSERT INTO holding_pen (cve_id, raw_id, raw_record_json, reason, quarantined_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (cve_id, q.raw_id, json.dumps(q.raw_record), q.reason, q.quarantined_at),
                )

            # Upsert valid samples and many-to-many links
            for s in samples:
                tags_str = json.dumps(s.tags)
                existing = conn.execute(
                    "SELECT file_type, signature, tags_json, first_seen, last_seen FROM samples WHERE sha256 = ?",
                    (s.sha256,),
                ).fetchone()

                if existing is None:
                    conn.execute(
                        """
                        INSERT INTO samples (
                            sha256, file_type, signature, tags_json,
                            first_seen, last_seen, raw_id, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            s.sha256,
                            s.file_type,
                            s.signature,
                            tags_str,
                            s.first_seen,
                            s.last_seen,
                            s.raw_id,
                            now,
                        ),
                    )
                    inserted += 1
                else:
                    old_tags = set(json.loads(str(existing["tags_json"])))
                    merged_tags = sorted(old_tags | set(s.tags))
                    merged_tags_str = json.dumps(merged_tags)
                    changed = (
                        str(existing["file_type"]) != s.file_type
                        or existing["signature"] != s.signature
                        or str(existing["tags_json"]) != merged_tags_str
                        or existing["last_seen"] != s.last_seen
                    )
                    if changed:
                        conn.execute(
                            """
                            UPDATE samples
                            SET file_type = ?, signature = ?, tags_json = ?,
                                last_seen = ?, raw_id = ?, updated_at = ?
                            WHERE sha256 = ?
                            """,
                            (
                                s.file_type,
                                s.signature,
                                merged_tags_str,
                                s.last_seen,
                                s.raw_id,
                                now,
                                s.sha256,
                            ),
                        )
                        updated += 1
                    else:
                        unchanged += 1

                conn.execute(
                    "INSERT OR IGNORE INTO cve_samples (cve_id, sha256) VALUES (?, ?)",
                    (cve_id, s.sha256),
                )

            if new_watermark is not None:
                conn.execute(
                    """
                    UPDATE cves
                    SET watermark_first_seen = ?, updated_at = ?
                    WHERE cve_id = ? AND (watermark_first_seen IS NULL OR watermark_first_seen < ?)
                    """,
                    (new_watermark, now, cve_id, new_watermark),
                )

        return LoadStats(inserted=inserted, updated=updated, unchanged=unchanged)

    def export_cve_samples(self, cve_id: str) -> list[dict[str, Any]]:
        """Read all deduplicated samples linked to a CVE."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT s.sha256, s.file_type, s.signature, s.tags_json, s.first_seen
                FROM samples s
                JOIN cve_samples cs ON cs.sha256 = s.sha256
                WHERE cs.cve_id = ?
                ORDER BY s.first_seen DESC, s.sha256 ASC
                """,
                (cve_id,),
            ).fetchall()
            return [
                {
                    "sha256": str(r["sha256"]),
                    "file_type": str(r["file_type"]),
                    "signature": r["signature"],
                    "tags": json.loads(str(r["tags_json"])),
                    "first_seen": str(r["first_seen"]),
                }
                for r in rows
            ]

    def start_run(self, mode: str) -> str:
        run_id = f"run_{secrets.token_hex(6)}"
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO runs (run_id, mode, started_at, status) VALUES (?, ?, ?, 'running')",
                (run_id, mode, _utc_now()),
            )
        return run_id

    def finish_run(self, run_id: str, status: str, report: RunReport) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE runs
                SET finished_at = ?, status = ?, fetched = ?, valid = ?,
                    quarantined = ?, inserted = ?, updated = ?, unchanged = ?
                WHERE run_id = ?
                """,
                (
                    _utc_now(),
                    status,
                    report.fetched,
                    report.valid,
                    report.quarantined,
                    report.inserted,
                    report.updated,
                    report.unchanged,
                    run_id,
                ),
            )
