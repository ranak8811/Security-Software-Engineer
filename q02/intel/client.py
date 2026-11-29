"""Resilient MalwareBazaar API client with shared rate limiter, retries, and secret safety."""

from __future__ import annotations

import os
import random
import stat
import time
from pathlib import Path
from typing import Any

import httpx

DEFAULT_API_URL = "https://mb-api.abuse.ch/api/v1/"
USER_AGENT = "ppln-intel-collector/2.3"
CLIENT_REF = "SpUZlvxojOsj/hU6C1Io"


class AuthError(Exception):
    """Raised on authentication failure (never retried)."""


class APIClientError(Exception):
    """Raised when API requests fail after retries or consecutive failure limit."""


def load_api_token(config_path: Path | None = None) -> str:
    """Read MBX_INTEL_TOKEN from environment or a restricted-permission config file."""
    env_token = os.environ.get("MBX_INTEL_TOKEN", "").strip()
    if env_token:
        return env_token

    if config_path is not None and config_path.is_file():
        mode = config_path.stat().st_mode
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise AuthError(
                f"Config file {config_path} has overly permissive permissions; expected 0600."
            )
        file_token = config_path.read_text(encoding="utf-8").strip()
        if file_token:
            return file_token

    raise AuthError("Missing API token: set MBX_INTEL_TOKEN environment variable.")


class SharedRateLimiter:
    """Simple thread-safe/sequential minimum-interval rate limiter."""

    def __init__(self, min_interval_s: float = 0.5) -> None:
        self.min_interval_s = max(0.0, min_interval_s)
        self._last_call = 0.0

    def wait(self) -> None:
        if self.min_interval_s <= 0:
            return
        now = time.monotonic()
        elapsed = now - self._last_call
        if elapsed < self.min_interval_s:
            time.sleep(self.min_interval_s - elapsed)
        self._last_call = time.monotonic()


class MalwareBazaarClient:
    """HTTP client for MalwareBazaar metadata queries (never downloads samples)."""

    def __init__(
        self,
        api_token: str,
        api_url: str = DEFAULT_API_URL,
        timeout_s: float = 15.0,
        max_retries: int = 3,
        max_consecutive_failures: int = 5,
        backoff_base_s: float = 1.0,
        rate_limiter: SharedRateLimiter | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not api_token:
            raise AuthError("API token must not be empty.")
        self._api_token = api_token
        self.api_url = api_url
        self.timeout_s = timeout_s
        self.max_retries = max_retries
        self.max_consecutive_failures = max_consecutive_failures
        self.backoff_base_s = backoff_base_s
        self.rate_limiter = rate_limiter or SharedRateLimiter()
        self._consecutive_failures = 0
        self._client = httpx.Client(timeout=timeout_s, transport=transport)

    def close(self) -> None:
        self._client.close()

    def _sleep_backoff(self, attempt: int) -> None:
        delay = self.backoff_base_s * (2**attempt) + random.uniform(0.0, 0.25)
        time.sleep(delay)

    def query_cve(self, cve_id: str, limit: int = 10) -> tuple[dict[str, str], dict[str, Any]]:
        """Query MalwareBazaar for metadata of samples referencing a CVE."""
        if self._consecutive_failures >= self.max_consecutive_failures:
            raise APIClientError(
                f"Aborting after {self._consecutive_failures} consecutive API failures."
            )

        # Request params saved in raw landing zone (never includes Auth-Key)
        form_data = {"query": "get_taginfo", "tag": cve_id, "limit": str(limit)}
        headers = {
            "Auth-Key": self._api_token,
            "User-Agent": USER_AGENT,
            "X-Client-Ref": CLIENT_REF,
        }

        last_err: Exception | None = None
        for attempt in range(self.max_retries + 1):
            self.rate_limiter.wait()
            try:
                resp = self._client.post(self.api_url, data=form_data, headers=headers)
            except httpx.HTTPError as exc:
                last_err = exc
                if attempt < self.max_retries:
                    self._sleep_backoff(attempt)
                    continue
                break

            if resp.status_code in {401, 403}:
                raise AuthError(f"Authentication rejected by API (HTTP {resp.status_code}).")

            if resp.status_code == 429 or resp.status_code >= 500:
                last_err = APIClientError(f"Transient HTTP {resp.status_code} for {cve_id}")
                if attempt < self.max_retries:
                    self._sleep_backoff(attempt)
                    continue
                break

            if resp.status_code >= 400:
                raise APIClientError(f"Unexpected HTTP {resp.status_code} for {cve_id}")

            payload: dict[str, Any] = resp.json()
            q_status = str(payload.get("query_status", ""))
            if q_status in {"illegal_api_key", "no_api_key", "user_blacklisted"}:
                raise AuthError(f"API authentication error: {q_status}")

            self._consecutive_failures = 0
            return form_data, payload

        self._consecutive_failures += 1
        raise APIClientError(
            f"Failed querying {cve_id} after {self.max_retries + 1} attempts: {last_err}"
        )
