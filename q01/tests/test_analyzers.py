"""Unit tests for every analyzer using recorded fixtures (no live network)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from easm.models import RawObservation
from easm.registry import get_check
from easm.runner import analyze_observations, replay_from_dir
from easm.schema_validator import validate_report

_FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def test_replay_from_fixture_is_deterministic_and_valid(tmp_path: Path) -> None:
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    shutil.copy(
        _FIXTURES_DIR / "observations_vulnerable.json",
        raw_dir / "vuln.example.com.observations.json",
    )

    first = replay_from_dir(raw_dir)
    second = replay_from_dir(raw_dir)

    assert len(first) == 1
    assert first == second

    report = first[0]
    validate_report(report)
    assert report["schema"] == "easm-report/3"
    assert report["domain"] == "vuln.example.com"

    findings = report["findings"]
    assert len(findings) >= 12
    assert all(str(f["id"]).startswith("EF-") for f in findings)

    checks_seen = {f["check"] for f in findings}
    assert checks_seen == {"dns", "email", "http_headers", "tls"}


def test_tls_analyzer_flags_expired_weak_key_sha1_and_tls11() -> None:
    payload = json.loads(
        (_FIXTURES_DIR / "observations_vulnerable.json").read_text(encoding="utf-8")
    )
    tls_raw = next(o for o in payload["observations"] if o["check_name"] == "tls")
    obs = RawObservation.from_dict(tls_raw)

    findings = get_check("tls").analyze(obs)
    titles = {f.title for f in findings}

    assert "TLS certificate has expired" in titles
    assert "Deprecated TLS protocol negotiated (TLSv1.1)" in titles
    assert "Weak TLS public key size (RSA 1024-bit)" in titles
    assert "Weak certificate signature algorithm (sha1)" in titles


def test_failed_observation_never_claims_no_issue_found() -> None:
    failed_obs = [
        RawObservation(
            check_name="tls",
            domain="down.example.com",
            collected_at="2026-11-27T12:00:00Z",
            status="failed",
            error="timeout: TLS handshake timed out on port 443",
        )
    ]
    report = analyze_observations(
        domain="down.example.com",
        observations=failed_obs,
        collected_at="2026-11-27T12:00:00Z",
        duration_ms=100,
    )
    validate_report(report)
    assert report["check_statuses"]["tls"]["status"] == "failed"
    assert "timeout" in report["check_statuses"]["tls"]["error"]
    assert report["findings"] == []
