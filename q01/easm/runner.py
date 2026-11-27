"""Core scan runner with bounded concurrency, timeouts, raw saving, and offline replay."""

from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any

import easm.checks  # noqa: F401  # Ensures all builtin checks register on import
from easm.input_norm import InvalidDomainError, normalize_domain
from easm.models import CheckOutcome, Finding, RawObservation, build_report
from easm.registry import BaseCheck, CollectorContext, get_check, get_registered_checks
from easm.schema_validator import validate_report


def analyze_observations(
    domain: str,
    observations: list[RawObservation],
    collected_at: str,
    duration_ms: int,
) -> dict[str, Any]:
    """Pure analysis step: convert RawObservations into a validated easm-report/3."""
    outcomes: dict[str, CheckOutcome] = {}
    findings: list[Finding] = []

    for obs in observations:
        outcomes[obs.check_name] = CheckOutcome(status=obs.status, error=obs.error)
        if obs.status == "ok":
            check = get_check(obs.check_name)
            findings.extend(check.analyze(obs))

    report = build_report(
        domain=domain,
        collected_at=collected_at,
        duration_ms=duration_ms,
        outcomes=outcomes,
        findings=findings,
    )
    validate_report(report)
    return report


def save_raw_observations(
    raw_dir: Path,
    domain: str,
    collected_at: str,
    observations: list[RawObservation],
) -> Path:
    """Save raw observations to disk so --replay can rebuild the report offline."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    out_path = raw_dir / f"{domain}.observations.json"
    payload = {
        "domain": domain,
        "collected_at": collected_at,
        "observations": [obs.to_dict() for obs in observations],
    }
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out_path


def replay_from_dir(raw_dir: Path) -> list[dict[str, Any]]:
    """Rebuild reports from saved raw observation files with zero network I/O."""
    if not raw_dir.is_dir():
        raise FileNotFoundError(f"Replay directory does not exist: {raw_dir}")

    files = sorted(raw_dir.glob("*.observations.json"))
    if not files:
        raise FileNotFoundError(f"No *.observations.json files found in: {raw_dir}")

    reports: list[dict[str, Any]] = []
    for file_path in files:
        payload = json.loads(file_path.read_text(encoding="utf-8"))
        domain = str(payload["domain"])
        collected_at = str(payload["collected_at"])
        observations = [
            RawObservation.from_dict(item) for item in payload.get("observations", [])
        ]
        report = analyze_observations(
            domain=domain,
            observations=observations,
            collected_at=collected_at,
            duration_ms=0,
        )
        reports.append(report)

    return reports


async def _run_one_check(
    check: BaseCheck,
    domain: str,
    ctx: CollectorContext,
) -> RawObservation:
    """Run one check with a per-check timeout and safe fallback on unexpected errors."""
    try:
        return await asyncio.wait_for(
            check.collect(domain, ctx),
            timeout=ctx.timeout_s + 2.0,
        )
    except TimeoutError:
        return RawObservation(
            check_name=check.name,
            domain=domain,
            collected_at=ctx.utc_now_iso(),
            status="failed",
            error=f"timeout: check '{check.name}' exceeded {ctx.timeout_s}s",
        )
    except Exception as exc:
        return RawObservation(
            check_name=check.name,
            domain=domain,
            collected_at=ctx.utc_now_iso(),
            status="failed",
            error=f"unexpected_error: {type(exc).__name__}: {exc}",
        )


async def scan_domain(
    raw_domain: str,
    ctx: CollectorContext | None = None,
    domain_deadline_s: float = 20.0,
    raw_dir: Path | None = None,
) -> dict[str, Any]:
    """Scan a single domain concurrently across all registered checks."""
    domain = normalize_domain(raw_domain)
    active_ctx = ctx or CollectorContext()
    collected_at = active_ctx.utc_now_iso()
    start_ms = time.monotonic()

    checks = get_registered_checks()
    tasks: dict[asyncio.Task[RawObservation], BaseCheck] = {
        asyncio.create_task(_run_one_check(check, domain, active_ctx)): check
        for check in checks
    }

    done, pending = await asyncio.wait(tasks.keys(), timeout=domain_deadline_s)

    observations: list[RawObservation] = []
    for task in done:
        observations.append(task.result())

    for task in pending:
        task.cancel()
        check = tasks[task]
        observations.append(
            RawObservation(
                check_name=check.name,
                domain=domain,
                collected_at=collected_at,
                status="failed",
                error=f"domain_deadline_exceeded: exceeded {domain_deadline_s}s",
            )
        )

    # Keep observation order deterministic
    observations.sort(key=lambda obs: obs.check_name)

    if raw_dir is not None:
        save_raw_observations(raw_dir, domain, collected_at, observations)

    duration_ms = int((time.monotonic() - start_ms) * 1000)
    return analyze_observations(
        domain=domain,
        observations=observations,
        collected_at=collected_at,
        duration_ms=duration_ms,
    )


async def scan_batch(
    raw_domains: list[str],
    ctx: CollectorContext | None = None,
    concurrency: int = 20,
    domain_deadline_s: float = 20.0,
    raw_dir: Path | None = None,
) -> tuple[list[dict[str, Any]], list[tuple[str, str]]]:
    """Scan multiple domains with bounded concurrency; skip invalid inputs safely."""
    active_ctx = ctx or CollectorContext()
    valid_domains: list[str] = []
    skipped: list[tuple[str, str]] = []
    seen: set[str] = set()

    for raw in raw_domains:
        text = raw.strip()
        if not text or text.startswith("#"):
            continue
        try:
            norm = normalize_domain(text)
            if norm not in seen:
                seen.add(norm)
                valid_domains.append(norm)
        except InvalidDomainError as exc:
            print(f"[WARN] Skipping invalid domain {text!r}: {exc}", file=sys.stderr)
            skipped.append((text, str(exc)))

    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def _bounded_scan(dom: str) -> dict[str, Any]:
        async with semaphore:
            return await scan_domain(
                dom,
                ctx=active_ctx,
                domain_deadline_s=domain_deadline_s,
                raw_dir=raw_dir,
            )

    reports = await asyncio.gather(*(_bounded_scan(d) for d in valid_domains))
    return list(reports), skipped
