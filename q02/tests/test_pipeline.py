"""Offline tests for the MalwareBazaar CVE Threat-Intel Pipeline (no live API calls)."""

from __future__ import annotations

import os
import signal
from pathlib import Path

import httpx
import pytest

from intel.client import (
    CLIENT_REF,
    USER_AGENT,
    AuthError,
    MalwareBazaarClient,
    SharedRateLimiter,
)
from intel.db import IntelDatabase
from intel.pipeline import (
    export_cve_json,
    replay_from_raw,
    run_single_cve,
    run_watchlist_sync,
)

_SHA_A = "a" * 64
_SHA_B = "b" * 64


def test_cve_with_no_samples(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["user-agent"] == USER_AGENT
        assert request.headers["x-client-ref"] == CLIENT_REF
        return httpx.Response(200, json={"query_status": "no_results"})

    db = IntelDatabase(tmp_path / "intel.db")
    client = MalwareBazaarClient(
        api_token="secret-token-value",
        rate_limiter=SharedRateLimiter(0.0),
        transport=httpx.MockTransport(handler),
    )
    try:
        doc, report = run_single_cve("CVE-2099-0001", client, db)
    finally:
        client.close()

    assert doc["schema"] == "mb-cve-record/2"
    assert doc["cve_id"] == "CVE-2099-0001"
    assert doc["sample_count"] == 0
    assert doc["first_seen"] is None
    assert doc["last_seen"] is None
    assert doc["samples"] == []
    assert report.fetched == 0
    assert report.quarantined == 0


def test_malformed_record_goes_to_holding_pen(tmp_path: Path) -> None:
    payload = {
        "query_status": "ok",
        "data": [
            {
                "sha256_hash": "not-a-valid-sha256",
                "first_seen": "2026-01-01 10:00:00",
                "file_type": "exe",
            },
            {
                "sha256_hash": _SHA_A,
                "first_seen": "2026-01-02 10:00:00",
                "file_type": "rtf",
                "signature": "Formbook",
                "tags": ["rtf", "office"],
            },
        ],
    }

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    db = IntelDatabase(tmp_path / "intel.db")
    client = MalwareBazaarClient(
        api_token="secret-token-value",
        rate_limiter=SharedRateLimiter(0.0),
        transport=httpx.MockTransport(handler),
    )
    try:
        doc, report = run_single_cve("CVE-2017-11882", client, db)
    finally:
        client.close()

    assert report.fetched == 2
    assert report.valid == 1
    assert report.quarantined == 1
    assert report.inserted == 1
    assert doc["sample_count"] == 1

    # Verify holding_pen row and ensure secret token never leaked into raw_responses
    with db._connect() as conn:
        hp_rows = conn.execute("SELECT reason FROM holding_pen").fetchall()
        assert len(hp_rows) == 1
        assert "sha256" in str(hp_rows[0]["reason"]).lower()

        raw_rows = conn.execute("SELECT request_params_json FROM raw_responses").fetchall()
        assert len(raw_rows) == 1
        assert "secret-token-value" not in str(raw_rows[0]["request_params_json"])


def test_429_retries_then_succeeds_and_401_does_not_retry(tmp_path: Path) -> None:
    attempts = {"count": 0}

    def handler_429(_request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] == 1:
            return httpx.Response(429, json={"error": "rate_limited"})
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "data": [
                    {
                        "sha256_hash": _SHA_A,
                        "first_seen": "2026-01-02 10:00:00",
                        "file_type": "exe",
                        "tags": ["trojan"],
                    }
                ],
            },
        )

    db = IntelDatabase(tmp_path / "intel.db")
    client = MalwareBazaarClient(
        api_token="tok",
        backoff_base_s=0.01,
        rate_limiter=SharedRateLimiter(0.0),
        transport=httpx.MockTransport(handler_429),
    )
    try:
        doc, _report = run_single_cve("CVE-2017-11882", client, db)
    finally:
        client.close()

    assert attempts["count"] == 2
    assert doc["sample_count"] == 1

    auth_attempts = {"count": 0}

    def handler_401(_request: httpx.Request) -> httpx.Response:
        auth_attempts["count"] += 1
        return httpx.Response(401, json={"query_status": "illegal_api_key"})

    bad_client = MalwareBazaarClient(
        api_token="bad-tok",
        max_retries=3,
        backoff_base_s=0.01,
        rate_limiter=SharedRateLimiter(0.0),
        transport=httpx.MockTransport(handler_401),
    )
    try:
        with pytest.raises(AuthError):
            bad_client.query_cve("CVE-2017-11882")
    finally:
        bad_client.close()

    assert auth_attempts["count"] == 1


def test_duplicate_sample_and_idempotent_sync_and_replay(tmp_path: Path) -> None:
    payload = {
        "query_status": "ok",
        "data": [
            {
                "sha256_hash": _SHA_A,
                "first_seen": "2026-01-02 10:00:00",
                "file_type": "rtf",
                "tags": ["alpha"],
            },
            {
                "sha256_hash": _SHA_A,
                "first_seen": "2026-01-02 10:00:00",
                "file_type": "rtf",
                "tags": ["beta"],
            },
        ],
    }

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    db = IntelDatabase(tmp_path / "intel.db")
    client = MalwareBazaarClient(
        api_token="tok",
        rate_limiter=SharedRateLimiter(0.0),
        transport=httpx.MockTransport(handler),
    )
    try:
        doc1, rep1 = run_single_cve("CVE-2017-11882", client, db)
        # Second sync for same CVE should skip via watermark and produce identical export
        rep2 = run_watchlist_sync(["CVE-2017-11882"], client, db)
        doc2 = export_cve_json("CVE-2017-11882", db)
        # Same sample linked to a second CVE -> many-to-many, not copied row
        _doc3, rep3 = run_single_cve("CVE-2018-0802", client, db)
    finally:
        client.close()

    assert rep1.inserted == 1
    assert doc1["sample_count"] == 1
    assert doc1["samples"][0]["tags"] == ["alpha", "beta"]
    assert rep2.inserted == 0
    assert doc1 == doc2
    assert rep3.unchanged == 1

    with db._connect() as conn:
        sample_rows = conn.execute("SELECT COUNT(*) AS c FROM samples").fetchone()
        link_rows = conn.execute("SELECT COUNT(*) AS c FROM cve_samples").fetchone()
        assert int(sample_rows["c"]) == 1
        assert int(link_rows["c"]) == 2

    # Replay from raw landing zone without any API client
    replay_rep = replay_from_raw(db)
    assert replay_rep.fetched >= 2


def test_interrupted_sync_resumes_from_checkpoint(tmp_path: Path) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body_text = request.content.decode("utf-8")
        calls.append(body_text)
        if "CVE-2017-11882" in body_text:
            # Simulate Ctrl+C arriving while processing first CVE on initial run only
            if len(calls) == 1:
                os.kill(os.getpid(), signal.SIGINT)
            return httpx.Response(
                200,
                json={
                    "query_status": "ok",
                    "data": [
                        {
                            "sha256_hash": _SHA_A,
                            "first_seen": "2026-01-02 10:00:00",
                            "file_type": "rtf",
                            "tags": ["office"],
                        }
                    ],
                },
            )
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "data": [
                    {
                        "sha256_hash": _SHA_B,
                        "first_seen": "2026-01-03 10:00:00",
                        "file_type": "exe",
                        "tags": ["dropper"],
                    }
                ],
            },
        )

    db = IntelDatabase(tmp_path / "intel.db")
    client = MalwareBazaarClient(
        api_token="tok",
        rate_limiter=SharedRateLimiter(0.0),
        transport=httpx.MockTransport(handler),
    )
    try:
        rep_interrupted = run_watchlist_sync(["CVE-2017-11882", "CVE-2021-44228"], client, db)
        assert rep_interrupted.interrupted is True
        assert rep_interrupted.cves_processed == ["CVE-2017-11882"]
        assert db.get_cve_watermark("CVE-2017-11882") == "2026-01-02 10:00:00"
        assert db.get_cve_watermark("CVE-2021-44228") is None

        # Resume run: first CVE is skipped by watermark, second CVE loads cleanly
        rep_resumed = run_watchlist_sync(["CVE-2017-11882", "CVE-2021-44228"], client, db)
        assert rep_resumed.interrupted is False
        assert rep_resumed.inserted == 1
        assert db.get_cve_watermark("CVE-2021-44228") == "2026-01-03 10:00:00"
    finally:
        client.close()
