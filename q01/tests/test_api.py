"""API integration tests with stubbed scanner (no live network)."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from easm.api import create_app
from easm.db import Database


async def _stub_scan_fn(domain: str) -> dict[str, Any]:
    return {
        "schema": "easm-report/3",
        "domain": domain,
        "run_metadata": {"collected_at": "2026-11-27T12:00:00Z", "duration_ms": 5},
        "check_statuses": {"tls": {"status": "ok"}},
        "findings": [
            {
                "id": "EF-1111111111",
                "title": "Missing HSTS header",
                "severity": "medium",
                "confidence": "High",
                "evidence": {"hsts": None},
                "remediation": "Enable HSTS.",
                "check": "http_headers",
            },
            {
                "id": "EF-2222222222",
                "title": "Missing CAA record",
                "severity": "low",
                "confidence": "High",
                "evidence": {"caa": []},
                "remediation": "Publish CAA record.",
                "check": "dns",
            },
        ],
    }


def _wait_for_completion(
    client: TestClient,
    scan_id: str,
    headers: dict[str, str],
) -> dict[str, Any]:
    for _ in range(40):
        resp = client.get(f"/v1/scans/{scan_id}", headers=headers)
        assert resp.status_code == 200
        body: dict[str, Any] = resp.json()
        if body["status"] in {"completed", "failed"}:
            return body
        time.sleep(0.05)
    raise AssertionError("Scan did not complete in time")


def test_api_submit_poll_findings_and_pagination(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"
    db = Database(db_path)
    _kid, raw_key = db.create_api_key("tenant-a")
    headers = {"X-Easm-Tenant-Key": raw_key}

    app = create_app(db_path=db_path, rate_limit_per_min=50, scan_fn=_stub_scan_fn)
    with TestClient(app) as client:
        submit = client.post("/v1/scans", json={"domains": ["example.com"]}, headers=headers)
        assert submit.status_code == 202
        scan_id = submit.json()["scan_id"]
        assert submit.headers["location"] == f"/v1/scans/{scan_id}"

        status_body = _wait_for_completion(client, scan_id, headers)
        assert status_body["status"] == "completed"

        page1 = client.get(f"/v1/scans/{scan_id}/findings?limit=1", headers=headers)
        assert page1.status_code == 200
        p1_data = page1.json()
        assert len(p1_data["items"]) == 1
        assert p1_data["next_cursor"] is not None

        page2 = client.get(
            f"/v1/scans/{scan_id}/findings?limit=1&cursor={p1_data['next_cursor']}",
            headers=headers,
        )
        assert page2.status_code == 200
        assert len(page2.json()["items"]) == 1
        assert page2.json()["next_cursor"] is None

        filtered = client.get(
            f"/v1/scans/{scan_id}/findings?severity=medium",
            headers=headers,
        )
        assert filtered.status_code == 200
        assert len(filtered.json()["items"]) == 1
        assert filtered.json()["items"][0]["severity"] == "medium"


def test_api_auth_isolation_rate_limit_idempotency_and_ssrf(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"
    db = Database(db_path)
    _kid_a, key_a = db.create_api_key("tenant-a")
    _kid_b, key_b = db.create_api_key("tenant-b")

    app = create_app(db_path=db_path, rate_limit_per_min=4, scan_fn=_stub_scan_fn)
    with TestClient(app) as client:
        # 1. Auth failure (missing & bad key)
        assert client.post("/v1/scans", json={"domains": ["example.com"]}).status_code == 401
        assert (
            client.post(
                "/v1/scans",
                json={"domains": ["example.com"]},
                headers={"X-Easm-Tenant-Key": "invalid"},
            ).status_code
            == 401
        )

        # 2. Idempotency: same key + same body -> same scan_id; different body -> 422
        idem_headers = {"X-Easm-Tenant-Key": key_a, "Idempotency-Key": "idem-1"}
        r1 = client.post("/v1/scans", json={"domains": ["example.com"]}, headers=idem_headers)
        assert r1.status_code == 202
        r2 = client.post("/v1/scans", json={"domains": ["example.com"]}, headers=idem_headers)
        assert r2.status_code == 202
        assert r2.json()["scan_id"] == r1.json()["scan_id"]

        r_mismatch = client.post(
            "/v1/scans", json={"domains": ["iana.org"]}, headers=idem_headers
        )
        assert r_mismatch.status_code == 422

        # 3. Cross-tenant isolation -> 404 (not 403)
        scan_id = r1.json()["scan_id"]
        other = client.get(f"/v1/scans/{scan_id}", headers={"X-Easm-Tenant-Key": key_b})
        assert other.status_code == 404

        # 4. SSRF / disallowed IP input rejected with 400
        ssrf_resp = client.post(
            "/v1/scans",
            json={"domains": ["169.254.169.254"]},
            headers={"X-Easm-Tenant-Key": key_a},
        )
        assert ssrf_resp.status_code == 400

        # 5. Rate limit -> 429 with Retry-After (tenant-a already made 4 calls above)
        limited = client.get(f"/v1/scans/{scan_id}", headers={"X-Easm-Tenant-Key": key_a})
        assert limited.status_code == 429
        assert "retry-after" in limited.headers
