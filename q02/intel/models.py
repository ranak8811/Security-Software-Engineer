"""Typed data models for the 6-stage CVE threat-intelligence pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class RawBatch:
    """Stage 1 (extract) output: unchanged raw API response and metadata."""

    cve_id: str
    request_params: dict[str, str]  # Never contains Auth-Key
    fetched_at: str
    raw_payload: dict[str, Any]
    raw_id: int | None = None


@dataclass(frozen=True)
class QuarantinedRecord:
    """Record that failed schema validation and goes to holding_pen."""

    cve_id: str
    raw_id: int | None
    raw_record: dict[str, Any]
    reason: str
    quarantined_at: str


@dataclass(frozen=True)
class ValidatedRecord:
    """Stage 2 (validate) output: verified raw sample record."""

    cve_id: str
    raw_id: int | None
    raw_record: dict[str, Any]


@dataclass(frozen=True)
class ValidationResult:
    """Combined Stage 2 output separating valid records from quarantined ones."""

    cve_id: str
    fetched_count: int
    valid_records: list[ValidatedRecord]
    quarantined_records: list[QuarantinedRecord]


@dataclass(frozen=True)
class NormalizedSample:
    """Stage 3 & 4 (normalise -> deduplicate) output."""

    sha256: str
    file_type: str
    signature: str | None
    tags: list[str]
    first_seen: str
    last_seen: str | None
    raw_id: int | None


@dataclass(frozen=True)
class LoadStats:
    """Stage 5 (load) output counts."""

    inserted: int = 0
    updated: int = 0
    unchanged: int = 0


@dataclass
class RunReport:
    """Aggregated counts across a single-CVE or watchlist sync run."""

    fetched: int = 0
    valid: int = 0
    quarantined: int = 0
    inserted: int = 0
    updated: int = 0
    unchanged: int = 0
    cves_processed: list[str] = field(default_factory=list)
    interrupted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "fetched": self.fetched,
            "valid": self.valid,
            "quarantined": self.quarantined,
            "inserted": self.inserted,
            "updated": self.updated,
            "unchanged": self.unchanged,
            "cves_processed": self.cves_processed,
            "interrupted": self.interrupted,
        }


def build_cve_export(
    cve_id: str,
    samples: list[dict[str, Any]],
) -> dict[str, Any]:
    """Stage 6 (export): build deterministic mb-cve-record/2 JSON document."""
    sorted_samples = sorted(
        samples,
        key=lambda s: (str(s.get("first_seen", "")), str(s.get("sha256", ""))),
        reverse=True,
    )
    first_seen_values = [str(s["first_seen"]) for s in sorted_samples if s.get("first_seen")]
    window_start = min(first_seen_values) if first_seen_values else None
    window_end = max(first_seen_values) if first_seen_values else None

    return {
        "schema": "mb-cve-record/2",
        "cve_id": cve_id,
        "sample_count": len(sorted_samples),
        "first_seen": window_start,
        "last_seen": window_end,
        "samples": [
            {
                "sha256": s["sha256"],
                "signature": s["signature"],
                "tags": s["tags"],
                "file_type": s["file_type"],
                "first_seen": s["first_seen"],
            }
            for s in sorted_samples
        ],
    }
