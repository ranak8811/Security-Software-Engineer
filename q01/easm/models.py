"""Core data models and deterministic ID helpers for the EASM scanner."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["High", "Med", "Low"]
CheckStatus = Literal["ok", "failed"]

SEVERITY_ORDER: dict[Severity, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


def make_finding_id(check_name: str, domain: str, rule_key: str) -> str:
    """Create a deterministic finding ID prefixed with EF-."""
    raw = f"{check_name}:{domain}:{rule_key}".encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()[:10].upper()
    return f"EF-{digest}"


@dataclass(frozen=True)
class RawObservation:
    """Raw network observation produced by a collector (no analysis)."""

    check_name: str
    domain: str
    collected_at: str  # UTC ISO-8601, e.g. "2026-11-27T07:00:00Z"
    status: CheckStatus
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> RawObservation:
        return cls(
            check_name=str(payload["check_name"]),
            domain=str(payload["domain"]),
            collected_at=str(payload["collected_at"]),
            status=payload["status"],
            data=dict(payload.get("data", {})),
            error=payload.get("error"),
        )


@dataclass(frozen=True)
class Finding:
    """Normalized security finding produced by a pure analyzer."""

    id: str
    title: str
    severity: Severity
    confidence: Confidence
    evidence: dict[str, Any] | str
    remediation: str
    check: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CheckOutcome:
    """Execution status of a single check for a domain."""

    status: CheckStatus
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"status": self.status}
        if self.error is not None:
            result["error"] = self.error
        return result


def build_report(
    domain: str,
    collected_at: str,
    duration_ms: int,
    outcomes: dict[str, CheckOutcome],
    findings: list[Finding],
) -> dict[str, Any]:
    """Build a deterministic easm-report/3 document."""
    sorted_findings = sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER[f.severity], f.check, f.id),
    )
    sorted_outcomes = {k: outcomes[k].to_dict() for k in sorted(outcomes)}
    return {
        "schema": "easm-report/3",
        "domain": domain,
        "run_metadata": {
            "collected_at": collected_at,
            "duration_ms": duration_ms,
        },
        "check_statuses": sorted_outcomes,
        "findings": [f.to_dict() for f in sorted_findings],
    }
