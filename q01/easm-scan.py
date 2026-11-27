#!/usr/bin/env python3
"""CLI and HTTP API entrypoint for the EASM passive security scanner."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import uvicorn

from easm.api import create_app
from easm.db import Database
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


def _handle_serve_cli(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="easm-scan.py serve")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host")
    parser.add_argument("--port", type=int, default=8080, help="Bind port")
    parser.add_argument("--db", type=Path, default=Path("easm.db"), help="SQLite DB path")
    parser.add_argument("--rate-limit", type=int, default=30, help="Requests/min per API key")
    args = parser.parse_args(argv)

    app = create_app(db_path=args.db, rate_limit_per_min=args.rate_limit)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def _handle_keys_cli(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="easm-scan.py keys")
    parser.add_argument("--db", type=Path, default=Path("easm.db"), help="SQLite DB path")
    sub = parser.add_subparsers(dest="action", required=True)

    create_p = sub.add_parser("create", help="Create a new API key (plaintext shown once)")
    create_p.add_argument("--name", required=True, help="Human-readable label for the key")

    sub.add_parser("list", help="List API keys")

    revoke_p = sub.add_parser("revoke", help="Revoke an API key by ID")
    revoke_p.add_argument("key_id", help="Key ID to revoke (e.g. key_abc123)")

    args = parser.parse_args(argv)
    db = Database(args.db)

    if args.action == "create":
        key_id, raw_key = db.create_api_key(args.name)
        print(json.dumps({"id": key_id, "name": args.name, "api_key": raw_key}, indent=2))
        print("[WARN] Save this API key now; it will never be shown again.", file=sys.stderr)
        return 0

    if args.action == "list":
        print(json.dumps(db.list_api_keys(), indent=2))
        return 0

    if args.action == "revoke":
        if db.revoke_api_key(args.key_id):
            print(json.dumps({"id": args.key_id, "revoked": True}, indent=2))
            return 0
        print(f"[ERROR] Key not found or already revoked: {args.key_id}", file=sys.stderr)
        return 2

    return 2


def main() -> int:
    argv = sys.argv[1:]
    if argv and argv[0] == "serve":
        return _handle_serve_cli(argv[1:])
    if argv and argv[0] == "keys":
        return _handle_keys_cli(argv[1:])
    return _handle_scan_cli(argv)


if __name__ == "__main__":
    raise SystemExit(main())
