#!/usr/bin/env python3
"""CLI and HTTP API entrypoint for the EASM scanner."""

import sys


def main() -> int:
    print("easm-scan initialized", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
