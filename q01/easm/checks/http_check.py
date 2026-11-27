"""Pluggable HTTP security headers and server banner leakage check."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from easm.models import Confidence, Finding, RawObservation, Severity, make_finding_id
from easm.registry import BaseCheck, CollectorContext, register_check
from easm.ssrf import SSRFBlockedError, resolve_and_validate_host

_MAX_REDIRECTS = 5
_VERSION_IN_HEADER_RE = re.compile(r"\d+\.\d+")


def _make_http_finding(
    domain: str,
    rule_key: str,
    title: str,
    severity: Severity,
    confidence: Confidence,
    evidence: dict[str, Any],
    remediation: str,
) -> Finding:
    return Finding(
        id=make_finding_id("http_headers", domain, rule_key),
        title=title,
        severity=severity,
        confidence=confidence,
        evidence=evidence,
        remediation=remediation,
        check="http_headers",
    )


async def _fetch_https_headers(domain: str, ctx: CollectorContext) -> dict[str, Any]:
    """Fetch HTTPS headers while validating every redirect hop against SSRF."""
    current_url = f"https://{domain}/"
    redirect_chain: list[str] = []

    async with httpx.AsyncClient(follow_redirects=False, timeout=ctx.timeout_s) as client:
        for _ in range(_MAX_REDIRECTS + 1):
            parsed = urlsplit(current_url)
            scheme = parsed.scheme.lower()
            if scheme not in {"http", "https"}:
                raise SSRFBlockedError(f"Unsupported redirect scheme: {scheme!r}")

            host = parsed.hostname
            if not host:
                raise ValueError(f"Missing hostname in URL: {current_url!r}")

            port = parsed.port or (443 if scheme == "https" else 80)
            targets = resolve_and_validate_host(host, port)
            pinned_ip = targets[0].ip

            # Build a URL pointing to the validated IP to prevent DNS rebinding
            ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
            path_q = parsed.path or "/"
            if parsed.query:
                path_q = f"{path_q}?{parsed.query}"
            pinned_url = f"{scheme}://{ip_host}:{port}{path_q}"

            headers = {
                "Host": parsed.netloc or host,
                "User-Agent": ctx.user_agent,
                "X-Scan-Ref": ctx.scan_ref,
            }
            extensions = {"sni_hostname": host} if scheme == "https" else {}

            resp = await client.get(pinned_url, headers=headers, extensions=extensions)
            if resp.status_code in {301, 302, 303, 307, 308} and "location" in resp.headers:
                next_url = urljoin(current_url, resp.headers["location"])
                redirect_chain.append(f"{resp.status_code} -> {next_url}")
                current_url = next_url
                continue

            return {
                "final_url": current_url,
                "final_scheme": scheme,
                "status_code": resp.status_code,
                "redirect_chain": redirect_chain,
                "headers": {k.lower(): v for k, v in resp.headers.items()},
            }

    raise ValueError(f"Exceeded maximum redirects ({_MAX_REDIRECTS})")


@register_check
class HTTPHeaderCheck(BaseCheck):
    """Checks for missing HTTP security headers and version leaks."""

    name = "http_headers"

    async def collect(self, domain: str, ctx: CollectorContext) -> RawObservation:
        collected_at = ctx.utc_now_iso()
        try:
            data = await _fetch_https_headers(domain, ctx)
            return RawObservation(
                check_name=self.name,
                domain=domain,
                collected_at=collected_at,
                status="ok",
                data=data,
            )
        except SSRFBlockedError as exc:
            error_msg = f"ssrf_blocked: {exc}"
        except httpx.TimeoutException:
            error_msg = "timeout: HTTP request timed out"
        except (httpx.HTTPError, OSError, ValueError) as exc:
            error_msg = f"http_failed: {exc}"

        return RawObservation(
            check_name=self.name,
            domain=domain,
            collected_at=collected_at,
            status="failed",
            error=error_msg,
        )

    def analyze(self, obs: RawObservation) -> list[Finding]:
        if obs.status != "ok":
            return []

        findings: list[Finding] = []
        domain = obs.domain
        headers: dict[str, str] = obs.data.get("headers", {})
        final_scheme = obs.data.get("final_scheme", "https")

        if final_scheme == "https" and "strict-transport-security" not in headers:
            findings.append(
                _make_http_finding(
                    domain=domain,
                    rule_key="missing_hsts",
                    title="Missing Strict-Transport-Security (HSTS) header",
                    severity="medium",
                    confidence="High",
                    evidence={"final_url": obs.data.get("final_url"), "hsts": None},
                    remediation="Set 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
                )
            )

        csp = headers.get("content-security-policy", "")
        if not csp:
            findings.append(
                _make_http_finding(
                    domain=domain,
                    rule_key="missing_csp",
                    title="Missing Content-Security-Policy (CSP) header",
                    severity="medium",
                    confidence="High",
                    evidence={"csp": None},
                    remediation="Define a restrictive Content-Security-Policy to mitigate XSS.",
                )
            )

        has_frame_ancestors = "frame-ancestors" in csp.lower()
        if "x-frame-options" not in headers and not has_frame_ancestors:
            findings.append(
                _make_http_finding(
                    domain=domain,
                    rule_key="missing_clickjacking_protection",
                    title="Missing clickjacking protection (X-Frame-Options or CSP frame-ancestors)",
                    severity="low",
                    confidence="High",
                    evidence={"x-frame-options": None, "csp_frame_ancestors": False},
                    remediation="Set 'X-Frame-Options: DENY' or CSP 'frame-ancestors'.",
                )
            )

        if headers.get("x-content-type-options", "").lower() != "nosniff":
            findings.append(
                _make_http_finding(
                    domain=domain,
                    rule_key="missing_nosniff",
                    title="Missing or weak X-Content-Type-Options header",
                    severity="low",
                    confidence="High",
                    evidence={"x-content-type-options": headers.get("x-content-type-options")},
                    remediation="Set 'X-Content-Type-Options: nosniff'.",
                )
            )

        if "referrer-policy" not in headers:
            findings.append(
                _make_http_finding(
                    domain=domain,
                    rule_key="missing_referrer_policy",
                    title="Missing Referrer-Policy header",
                    severity="info",
                    confidence="High",
                    evidence={"referrer-policy": None},
                    remediation="Set 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.",
                )
            )

        leaked_headers: dict[str, str] = {}
        for h_name in ("server", "x-powered-by", "x-aspnet-version"):
            value = headers.get(h_name)
            if value and _VERSION_IN_HEADER_RE.search(value):
                leaked_headers[h_name] = value

        if leaked_headers:
            findings.append(
                _make_http_finding(
                    domain=domain,
                    rule_key="server_version_disclosure",
                    title="Server or framework version disclosed in HTTP headers",
                    severity="low",
                    confidence="High",
                    evidence=leaked_headers,
                    remediation="Remove or generalize Server and X-Powered-By version strings.",
                )
            )

        return findings
