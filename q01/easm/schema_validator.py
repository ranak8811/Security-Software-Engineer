"""JSON Schema validation for easm-report/3 output."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import jsonschema

_SCHEMA_PATH = Path(__file__).resolve().parent / "schema" / "easm-report-3.schema.json"


@lru_cache(maxsize=1)
def load_report_schema() -> dict[str, Any]:
    """Load and cache the easm-report/3 JSON Schema from disk."""
    raw = _SCHEMA_PATH.read_text(encoding="utf-8")
    loaded: dict[str, Any] = json.loads(raw)
    return loaded


def validate_report(report: dict[str, Any]) -> None:
    """Validate a report dictionary against the easm-report/3 schema."""
    schema = load_report_schema()
    jsonschema.validate(instance=report, schema=schema)
