"""Explicit 6-stage threat-intelligence pipeline: extract -> validate -> normalise -> deduplicate -> load -> export."""

from __future__ import annotations

import re
import signal
import sys
from datetime import datetime, timezone
from typing import Any

from intel.client import MalwareBazaarClient
from intel.db import IntelDatabase
from intel.models import (
    LoadStats,
    NormalizedSample,
    QuarantinedRecord,
    RawBatch,
    RunReport,
    ValidatedRecord,
    ValidationResult,
    build_cve_export,
)

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- Stage 1: Extract ---


def extract_cve(
    cve_id: str,
    client: MalwareBazaarClient,
    db: IntelDatabase,
    limit: int = 10,
) -> RawBatch:
    """Stage 1: Fetch raw API response and store it unchanged in the raw landing zone."""
    params, payload = client.query_cve(cve_id, limit=limit)
    batch = RawBatch(
        cve_id=cve_id,
        request_params=params,
        fetched_at=_utc_now(),
        raw_payload=payload,
    )
    raw_id = db.save_raw_response(batch)
    return RawBatch(
        cve_id=batch.cve_id,
        request_params=batch.request_params,
        fetched_at=batch.fetched_at,
        raw_payload=batch.raw_payload,
        raw_id=raw_id,
    )


# --- Stage 2: Validate ---


def validate_batch(batch: RawBatch) -> ValidationResult:
    """Stage 2: Validate raw API records; malformed items go to holding_pen."""
    payload = batch.raw_payload
    q_status = str(payload.get("query_status", ""))
    data_list = payload.get("data")

    if q_status in {"no_results", "tag_not_found"} or data_list is None:
        return ValidationResult(
            cve_id=batch.cve_id,
            fetched_count=0,
            valid_records=[],
            quarantined_records=[],
        )

    if not isinstance(data_list, list):
        q = QuarantinedRecord(
            cve_id=batch.cve_id,
            raw_id=batch.raw_id,
            raw_record={"raw_data": str(data_list)},
            reason="API 'data' field is not a list",
            quarantined_at=_utc_now(),
        )
        return ValidationResult(
            cve_id=batch.cve_id,
            fetched_count=1,
            valid_records=[],
            quarantined_records=[q],
        )

    valid: list[ValidatedRecord] = []
    quarantined: list[QuarantinedRecord] = []

    for item in data_list:
        if not isinstance(item, dict):
            quarantined.append(
                QuarantinedRecord(
                    cve_id=batch.cve_id,
                    raw_id=batch.raw_id,
                    raw_record={"item": str(item)},
                    reason="Record is not a JSON object",
                    quarantined_at=_utc_now(),
                )
            )
            continue

        sha = item.get("sha256_hash")
        first_seen = item.get("first_seen")
        file_type = item.get("file_type")

        reason: str | None = None
        if not isinstance(sha, str) or not _SHA256_RE.match(sha.strip()):
            reason = "Missing or invalid sha256_hash"
        elif not isinstance(first_seen, str) or not first_seen.strip():
            reason = "Missing or empty first_seen"
        elif file_type is not None and not isinstance(file_type, str):
            reason = "Invalid file_type field"

        if reason is not None:
            quarantined.append(
                QuarantinedRecord(
                    cve_id=batch.cve_id,
                    raw_id=batch.raw_id,
                    raw_record=item,
                    reason=reason,
                    quarantined_at=_utc_now(),
                )
            )
        else:
            valid.append(
                ValidatedRecord(
                    cve_id=batch.cve_id,
                    raw_id=batch.raw_id,
                    raw_record=item,
                )
            )

    return ValidationResult(
        cve_id=batch.cve_id,
        fetched_count=len(data_list),
        valid_records=valid,
        quarantined_records=quarantined,
    )


# --- Stage 3: Normalise ---


def normalise_records(
    records: list[ValidatedRecord],
    watermark: str | None = None,
) -> list[NormalizedSample]:
    """Stage 3: Normalise fields and filter out samples older than or equal to watermark."""
    normalised: list[NormalizedSample] = []

    for rec in records:
        raw = rec.raw_record
        first_seen = str(raw["first_seen"]).strip()
        if watermark is not None and first_seen <= watermark:
            continue

        sha256 = str(raw["sha256_hash"]).strip().lower()
        file_type = str(raw.get("file_type") or "unknown").strip().lower()

        sig_raw = raw.get("signature")
        signature = str(sig_raw).strip() if isinstance(sig_raw, str) and sig_raw.strip() else None

        tags_raw = raw.get("tags") or []
        tags: list[str] = []
        if isinstance(tags_raw, list):
            tags = sorted({str(t).strip().lower() for t in tags_raw if str(t).strip()})
        if signature and signature.lower() not in tags:
            tags = sorted({*tags, signature.lower()})

        last_seen_raw = raw.get("last_seen")
        last_seen = (
            str(last_seen_raw).strip()
            if isinstance(last_seen_raw, str) and last_seen_raw.strip()
            else None
        )

        normalised.append(
            NormalizedSample(
                sha256=sha256,
                file_type=file_type,
                signature=signature,
                tags=tags,
                first_seen=first_seen,
                last_seen=last_seen,
                raw_id=rec.raw_id,
            )
        )

    return normalised


# --- Stage 4: Deduplicate ---


def deduplicate_samples(samples: list[NormalizedSample]) -> list[NormalizedSample]:
    """Stage 4: Collapse duplicate sha256 entries within a batch, merging tags."""
    by_sha: dict[str, NormalizedSample] = {}
    for sample in samples:
        existing = by_sha.get(sample.sha256)
        if existing is None:
            by_sha[sample.sha256] = sample
            continue
        merged_tags = sorted(set(existing.tags) | set(sample.tags))
        earliest_first = min(existing.first_seen, sample.first_seen)
        by_sha[sample.sha256] = NormalizedSample(
            sha256=sample.sha256,
            file_type=sample.file_type or existing.file_type,
            signature=sample.signature or existing.signature,
            tags=merged_tags,
            first_seen=earliest_first,
            last_seen=sample.last_seen or existing.last_seen,
            raw_id=sample.raw_id,
        )
    return list(by_sha.values())


# --- Stage 5: Load ---


def load_into_db(
    cve_id: str,
    samples: list[NormalizedSample],
    quarantined: list[QuarantinedRecord],
    db: IntelDatabase,
) -> LoadStats:
    """Stage 5: Atomically upsert samples, quarantine bad records, and advance watermark."""
    new_watermark = max((s.first_seen for s in samples), default=None)
    return db.commit_cve_batch(
        cve_id=cve_id,
        samples=samples,
        quarantined=quarantined,
        new_watermark=new_watermark,
    )


# --- Stage 6: Export ---


def export_cve_json(cve_id: str, db: IntelDatabase) -> dict[str, Any]:
    """Stage 6: Export a CVE record in mb-cve-record/2 format."""
    samples = db.export_cve_samples(cve_id)
    return build_cve_export(cve_id=cve_id, samples=samples)


# --- Orchestration ---


def process_raw_batch(
    batch: RawBatch,
    db: IntelDatabase,
    report: RunReport,
    use_watermark: bool = True,
) -> None:
    """Run stages 2 -> 5 on a single RawBatch and accumulate counts into report."""
    watermark = db.get_cve_watermark(batch.cve_id) if use_watermark else None
    val_res = validate_batch(batch)
    norm_samples = normalise_records(val_res.valid_records, watermark=watermark)
    deduped = deduplicate_samples(norm_samples)
    stats = load_into_db(batch.cve_id, deduped, val_res.quarantined_records, db)

    report.fetched += val_res.fetched_count
    report.valid += len(val_res.valid_records)
    report.quarantined += len(val_res.quarantined_records)
    report.inserted += stats.inserted
    report.updated += stats.updated
    report.unchanged += stats.unchanged
    if batch.cve_id not in report.cves_processed:
        report.cves_processed.append(batch.cve_id)


def run_single_cve(
    cve_id: str,
    client: MalwareBazaarClient,
    db: IntelDatabase,
    limit: int = 10,
) -> tuple[dict[str, Any], RunReport]:
    """Execute the full 6-stage pipeline for one CVE."""
    run_id = db.start_run("single")
    report = RunReport()
    try:
        batch = extract_cve(cve_id, client, db, limit=limit)
        process_raw_batch(batch, db, report, use_watermark=True)
        export_doc = export_cve_json(cve_id, db)
        db.finish_run(run_id, "completed", report)
        return export_doc, report
    except Exception:
        db.finish_run(run_id, "failed", report)
        raise


def run_watchlist_sync(
    cve_ids: list[str],
    client: MalwareBazaarClient,
    db: IntelDatabase,
    limit: int = 10,
) -> RunReport:
    """Incrementally sync a watchlist of CVEs with checkpointed resume on SIGINT/SIGTERM."""
    run_id = db.start_run("sync")
    report = RunReport()
    stop_requested = False

    def _on_signal(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True
        print("[WARN] Interrupt received; finishing current checkpoint safely.", file=sys.stderr)

    old_int = signal.getsignal(signal.SIGINT)
    old_term = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    try:
        for cve_id in cve_ids:
            if stop_requested:
                report.interrupted = True
                break
            batch = extract_cve(cve_id, client, db, limit=limit)
            process_raw_batch(batch, db, report, use_watermark=True)

        status = "interrupted" if report.interrupted else "completed"
        db.finish_run(run_id, status, report)
        return report
    except Exception:
        db.finish_run(run_id, "failed", report)
        raise
    finally:
        signal.signal(signal.SIGINT, old_int)
        signal.signal(signal.SIGTERM, old_term)


def replay_from_raw(
    db: IntelDatabase,
    cve_id: str | None = None,
) -> RunReport:
    """Re-run stages 2 -> 5 from stored raw_responses with zero API calls."""
    run_id = db.start_run("replay")
    report = RunReport()
    try:
        batches = db.list_raw_responses(cve_id=cve_id)
        for batch in batches:
            process_raw_batch(batch, db, report, use_watermark=False)
        db.finish_run(run_id, "completed", report)
        return report
    except Exception:
        db.finish_run(run_id, "failed", report)
        raise
