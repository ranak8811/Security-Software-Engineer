#!/usr/bin/env python3
"""CLI and HTTP API entrypoint for the EASM passive security scanner."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from easm.input_norm import InvalidDomainError
from easm.models import SEVERITY_ORDER, Severity
from easm.registry import CollectorContext
from easm.runner import replay_from_dir, scan_batch, scan_domain

_VALID_SEVERITIES: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")


def _has_finding_at_or_above(reports: list[dict[str, Any]], threshold: Severity) -> bool:
    """Check if any report contains a finding >= the --fail-on severity threshold."""
    limit = SEVERITY_ORDER[threshold]
    for report in reports:
        for finding in report.get("findings", []):
            sev = finding.get("severity")
            if sev in SEVERITY_ORDER and SEVERITY_ORDER[sev] <= limit:
                return True
    return False


def _write_reports(reports: list[dict[str, Any]], out_dir: Path | None) -> None:
    """Write reports to --out/<domain>.json or print to stdout."""
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        for report in reports:
            domain = str(report["domain"])
            dest = out_dir / f"{domain}.json"
            dest.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            print(f"[INFO] Wrote report: {dest}", file=sys.stderr)
        return

    if len(reports) == 1:
        print(json.dumps(reports[0], indent=2))
    else:
        print(json.dumps(reports, indent=2))


def _build_scan_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="easm-scan.py",
        description="Passive External Attack Surface Management (EASM) scanner.",
    )
    parser.add_argument("domain", nargs="?", help="Single domain to scan (e.g. example.com)")
    parser.add_argument("--input", type=Path, help="File containing one domain per line")
    parser.add_argument("--out", type=Path, help="Directory to write <domain>.json reports")
    parser.add_argument("--concurrency", type=int, default=20, help="Max concurrent domains")
    parser.add_argument("--timeout", type=float, default=8.0, help="Per-check timeout (seconds)")
    parser.add_argument("--deadline", type=float, default=20.0, help="Per-domain deadline (seconds)")
    parser.add_argument("--save-raw", type=Path, help="Directory to save raw observations")
    parser.add_argument("--replay", type=Path, help="Rebuild reports offline from raw directory")
    parser.add_argument(
        "--fail-on",
        choices=_VALID_SEVERITIES,
        help="Exit with code 1 if findings exist at or above this severity",
    )
    return parser


def _handle_scan_cli(argv: list[str]) -> int:
    parser = _build_scan_parser()
    args = parser.parse_args(argv)

    if args.replay is not None:
        try:
            reports = replay_from_dir(args.replay)
            _write_reports(reports, args.out)
        except (FileNotFoundError, ValueError, KeyError) as exc:
            print(f"[ERROR] Replay failed: {exc}", file=sys.stderr)
            return 2
        if args.fail_on and _has_finding_at_or_above(reports, args.fail_on):
            return 1
        return 0

    ctx = CollectorContext(timeout_s=args.timeout)

    if args.input is not None:
        if not args.input.is_file():
            print(f"[ERROR] Input file not found: {args.input}", file=sys.stderr)
            return 2
        lines = args.input.read_text(encoding="utf-8").splitlines()
        try:
            reports, _skipped = asyncio.run(
                scan_batch(
                    lines,
                    ctx=ctx,
                    concurrency=args.concurrency,
                    domain_deadline_s=args.deadline,
                    raw_dir=args.save_raw,
                )
            )
            _write_reports(reports, args.out)
        except Exception as exc:
            print(f"[ERROR] Batch scan failed: {exc}", file=sys.stderr)
            return 3
        if args.fail_on and _has_finding_at_or_above(reports, args.fail_on):
            return 1
        return 0

    if args.domain:
        try:
            report = asyncio.run(
                scan_domain(
                    args.domain,
                    ctx=ctx,
                    domain_deadline_s=args.deadline,
                    raw_dir=args.save_raw,
                )
            )
            _write_reports([report], args.out)
        except InvalidDomainError as exc:
            print(f"[ERROR] Invalid domain: {exc}", file=sys.stderr)
            return 2
        except Exception as exc:
            print(f"[ERROR] Scan failed: {exc}", file=sys.stderr)
            return 3
        if args.fail_on and _has_finding_at_or_above([report], args.fail_on):
            return 1
        return 0

    parser.print_help(sys.stderr)
    return 2


def main() -> int:
    argv = sys.argv[1:]
    if argv and argv[0] == "serve":
        print("[INFO] HTTP API server will be wired in Phase 4.", file=sys.stderr)
        return 0
    if argv and argv[0] == "keys":
        print("[INFO] API key management will be wired in Phase 4.", file=sys.stderr)
        return 0
    return _handle_scan_cli(argv)


if __name__ == "__main__":
    raise SystemExit(main())
