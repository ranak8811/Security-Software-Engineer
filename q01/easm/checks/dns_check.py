"""Pluggable DNS security and linked-asset discovery check."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver

from easm.models import Confidence, Finding, RawObservation, Severity, make_finding_id
from easm.registry import BaseCheck, CollectorContext, register_check

_RECORD_TYPES = ("A", "AAAA", "NS", "MX", "TXT", "CNAME", "CAA")
_SECRET_TXT_RE = re.compile(r"(?:password|secret|api[_-]?key|token)\s*=", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _make_dns_finding(
    domain: str,
    rule_key: str,
    title: str,
    severity: Severity,
    confidence: Confidence,
    evidence: dict[str, Any],
    remediation: str,
) -> Finding:
    return Finding(
        id=make_finding_id("dns", domain, rule_key),
        title=title,
        severity=severity,
        confidence=confidence,
        evidence=evidence,
        remediation=remediation,
        check="dns",
    )


async def _query_dns(
    resolver: dns.asyncresolver.Resolver,
    domain: str,
    record_type: str,
) -> tuple[list[str], str | None]:
    """Query one DNS record type and return (values, error_code)."""
    try:
        answer = await resolver.resolve(domain, record_type)
        values = [rdata.to_text().strip('"') for rdata in answer]
        return sorted(values), None
    except dns.resolver.NXDOMAIN:
        return [], "nxdomain"
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return [], None
    except dns.exception.Timeout:
        return [], "timeout"
    except dns.exception.DNSException as exc:
        return [], f"dns_error:{type(exc).__name__}"


@register_check
class DNSCheck(BaseCheck):
    """Collects DNS records and checks for misconfigurations and linked assets."""

    name = "dns"

    async def collect(self, domain: str, ctx: CollectorContext) -> RawObservation:
        collected_at = ctx.utc_now_iso()
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = ctx.timeout_s
        resolver.timeout = min(ctx.timeout_s, 4.0)

        records: dict[str, list[str]] = {}
        query_errors: dict[str, str] = {}

        for rtype in _RECORD_TYPES:
            values, err = await _query_dns(resolver, domain, rtype)
            records[rtype] = values
            if err == "nxdomain":
                return RawObservation(
                    check_name=self.name,
                    domain=domain,
                    collected_at=collected_at,
                    status="failed",
                    error=f"nxdomain: {domain} does not exist in DNS",
                )
            if err is not None:
                query_errors[rtype] = err

        if len(query_errors) == len(_RECORD_TYPES):
            return RawObservation(
                check_name=self.name,
                domain=domain,
                collected_at=collected_at,
                status="failed",
                error=f"dns_failed: all DNS queries failed ({query_errors})",
            )

        # Check if a CNAME points to a non-existent domain (subdomain takeover risk)
        dangling_cnames: list[str] = []
        for cname_target in records.get("CNAME", []):
            clean_target = cname_target.rstrip(".")
            _, cname_err = await _query_dns(resolver, clean_target, "A")
            if cname_err == "nxdomain":
                dangling_cnames.append(clean_target)

        return RawObservation(
            check_name=self.name,
            domain=domain,
            collected_at=collected_at,
            status="ok",
            data={
                "records": records,
                "query_errors": query_errors,
                "dangling_cnames": sorted(dangling_cnames),
            },
        )

    def analyze(self, obs: RawObservation) -> list[Finding]:
        if obs.status != "ok":
            return []

        findings: list[Finding] = []
        domain = obs.domain
        records: dict[str, list[str]] = obs.data.get("records", {})
        dangling_cnames: list[str] = obs.data.get("dangling_cnames", [])

        if not records.get("CAA"):
            findings.append(
                _make_dns_finding(
                    domain=domain,
                    rule_key="missing_caa",
                    title="Missing DNS CAA record",
                    severity="low",
                    confidence="High",
                    evidence={"caa_records": []},
                    remediation="Publish a CAA record listing which CAs can issue certificates for this domain.",
                )
            )

        ns_records = records.get("NS", [])
        if len(ns_records) == 1:
            findings.append(
                _make_dns_finding(
                    domain=domain,
                    rule_key="single_ns",
                    title="Only one authoritative NS record configured",
                    severity="medium",
                    confidence="High",
                    evidence={"ns_records": ns_records},
                    remediation="Add at least one redundant authoritative nameserver.",
                )
            )

        if dangling_cnames:
            findings.append(
                _make_dns_finding(
                    domain=domain,
                    rule_key="dangling_cname",
                    title="Potential dangling CNAME target (NXDOMAIN)",
                    severity="high",
                    confidence="Med",
                    evidence={"dangling_cnames": dangling_cnames},
                    remediation="Remove unused CNAME records or reclaim the target service.",
                )
            )

        for txt in records.get("TXT", []):
            if _SECRET_TXT_RE.search(txt):
                findings.append(
                    _make_dns_finding(
                        domain=domain,
                        rule_key="txt_secret_leak",
                        title="Potential credential or token exposed in DNS TXT record",
                        severity="high",
                        confidence="Med",
                        evidence={"txt_snippet": txt[:120]},
                        remediation="Remove secrets from public TXT records and rotate exposed credentials.",
                    )
                )
                break

        private_ips: set[str] = set()
        for txt in records.get("TXT", []):
            for match in _IPV4_RE.findall(txt):
                try:
                    if ipaddress.ip_address(match).is_private:
                        private_ips.add(match)
                except ValueError:
                    continue
        if private_ips:
            findings.append(
                _make_dns_finding(
                    domain=domain,
                    rule_key="txt_private_ip",
                    title="Internal private IP address disclosed in DNS TXT record",
                    severity="low",
                    confidence="High",
                    evidence={"private_ips": sorted(private_ips)},
                    remediation="Avoid publishing internal RFC1918 IP addresses in public DNS TXT records.",
                )
            )

        findings.append(
            _make_dns_finding(
                domain=domain,
                rule_key="linked_assets",
                title="External DNS infrastructure and linked assets discovered",
                severity="info",
                confidence="High",
                evidence={
                    "a": records.get("A", []),
                    "aaaa": records.get("AAAA", []),
                    "ns": ns_records,
                    "mx": records.get("MX", []),
                    "cname": records.get("CNAME", []),
                },
                remediation="Review linked DNS, mail, and hosting services periodically.",
            )
        )

        return findings
