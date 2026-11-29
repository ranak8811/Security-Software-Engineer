#!/usr/bin/env python3
"""CLI entrypoint for the MalwareBazaar CVE Threat-Intel Pipeline."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from intel.client import APIClientError, AuthError, MalwareBazaarClient, load_api_token
from intel.db import IntelDatabase
from intel.pipeline import (
    export_cve_json,
    replay_from_raw,
    run_single_cve,
    run_watchlist_sync,
)

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def _normalize_cve(raw: str) -> str:
    text = raw.strip().upper()
    if not _CVE_RE.match(text):
        raise ValueError(f"Invalid CVE identifier: {raw!r}")
    return text


def _load_watchlist(path: Path) -> list[str]:
    if not path.is_file():
        raise FileNotFoundError(f"Watchlist file not found: {path}")
    cves: list[str] = []
    seen: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        norm = _normalize_cve(stripped)
        if norm not in seen:
            seen.add(norm)
            cves.append(norm)
    return cves


def _handle_sync(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="mb-cve.py sync")
    parser.add_argument("--watchlist", type=Path, required=True, help="File with one CVE per line")
    parser.add_argument("--db", type=Path, default=Path("intel.db"), help="SQLite DB path")
    parser.add_argument("--out-dir", type=Path, help="Optional directory to export CVE JSONs")
    parser.add_argument("--limit", type=int, default=10, help="Max samples per CVE query")
    parser.add_argument("--token-file", type=Path, help="Optional restricted token file (0600)")
    args = parser.parse_args(argv)

    try:
        cve_ids = _load_watchlist(args.watchlist)
        token = load_api_token(args.token_file)
    except (FileNotFoundError, ValueError, AuthError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    db = IntelDatabase(args.db)
    client = MalwareBazaarClient(api_token=token)
    try:
        report = run_watchlist_sync(cve_ids, client, db, limit=args.limit)
        if args.out_dir is not None:
            args.out_dir.mkdir(parents=True, exist_ok=True)
            for cve_id in cve_ids:
                doc = export_cve_json(cve_id, db)
                (args.out_dir / f"{cve_id}.json").write_text(
                    json.dumps(doc, indent=2) + "\n", encoding="utf-8"
                )
        print(json.dumps(report.to_dict(), indent=2))
        return 1 if report.interrupted else 0
    except (AuthError, APIClientError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 3
    finally:
        client.close()


def _handle_replay(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="mb-cve.py replay")
    parser.add_argument("--db", type=Path, default=Path("intel.db"), help="SQLite DB path")
    parser.add_argument("--cve", help="Optional single CVE to replay")
    args = parser.parse_args(argv)

    cve_id = _normalize_cve(args.cve) if args.cve else None
    db = IntelDatabase(args.db)
    report = replay_from_raw(db, cve_id=cve_id)
    print(json.dumps(report.to_dict(), indent=2))
    return 0


def _handle_single(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="mb-cve.py",
        description="Collect MalwareBazaar metadata for a CVE.",
    )
    parser.add_argument("cve", help="CVE identifier (e.g. CVE-2017-11882)")
    parser.add_argument("--db", type=Path, default=Path("intel.db"), help="SQLite DB path")
    parser.add_argument("--out", type=Path, help="Write JSON output to file instead of stdout")
    parser.add_argument("--limit", type=int, default=10, help="Max samples to collect")
    parser.add_argument("--token-file", type=Path, help="Optional restricted token file (0600)")
    args = parser.parse_args(argv)

    try:
        cve_id = _normalize_cve(args.cve)
        token = load_api_token(args.token_file)
    except (ValueError, AuthError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    db = IntelDatabase(args.db)
    client = MalwareBazaarClient(api_token=token)
    try:
        export_doc, report = run_single_cve(cve_id, client, db, limit=args.limit)
        print(f"[INFO] Run stats: {json.dumps(report.to_dict())}", file=sys.stderr)
        rendered = json.dumps(export_doc, indent=2) + "\n"
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(rendered, encoding="utf-8")
        else:
            print(rendered, end="")
        return 0
    except (AuthError, APIClientError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 3
    finally:
        client.close()


def main() -> int:
    argv = sys.argv[1:]
    if argv and argv[0] == "sync":
        return _handle_sync(argv[1:])
    if argv and argv[0] == "replay":
        return _handle_replay(argv[1:])
    if not argv:
        print("Usage: mb-cve.py <CVE-YYYY-NNNN> | sync --watchlist ... | replay --db ...", file=sys.stderr)
        return 2
    return _handle_single(argv)


if __name__ == "__main__":
    raise SystemExit(main())
