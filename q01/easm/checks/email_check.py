"""Pluggable Email security check (SPF, DMARC, DKIM)."""

from __future__ import annotations

from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver

from easm.models import Confidence, Finding, RawObservation, Severity, make_finding_id
from easm.registry import BaseCheck, CollectorContext, register_check

_COMMON_DKIM_SELECTORS = ("default", "google", "selector1", "selector2")


def _make_email_finding(
    domain: str,
    rule_key: str,
    title: str,
    severity: Severity,
    confidence: Confidence,
    evidence: dict[str, Any],
    remediation: str,
) -> Finding:
    return Finding(
        id=make_finding_id("email", domain, rule_key),
        title=title,
        severity=severity,
        confidence=confidence,
        evidence=evidence,
        remediation=remediation,
        check="email",
    )


async def _fetch_txt(
    resolver: dns.asyncresolver.Resolver,
    qname: str,
) -> tuple[list[str], str | None]:
    """Query TXT records and decode chunks into plain strings."""
    try:
        answer = await resolver.resolve(qname, "TXT")
        records = [
            rdata.to_text().replace('" "', "").strip('"')
            for rdata in answer
        ]
        return records, None
    except dns.resolver.NXDOMAIN:
        return [], "nxdomain"
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return [], None
    except dns.exception.Timeout:
        return [], "timeout"
    except dns.exception.DNSException as exc:
        return [], f"dns_error:{type(exc).__name__}"


@register_check
class EmailCheck(BaseCheck):
    """Checks SPF, DMARC, and common DKIM DNS records."""

    name = "email"

    async def collect(self, domain: str, ctx: CollectorContext) -> RawObservation:
        collected_at = ctx.utc_now_iso()
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = ctx.timeout_s
        resolver.timeout = min(ctx.timeout_s, 4.0)

        root_txt, root_err = await _fetch_txt(resolver, domain)
        if root_err in {"nxdomain", "timeout"}:
            return RawObservation(
                check_name=self.name,
                domain=domain,
                collected_at=collected_at,
                status="failed",
                error=f"{root_err}: failed to query TXT for {domain}",
            )

        dmarc_txt, dmarc_err = await _fetch_txt(resolver, f"_dmarc.{domain}")
        if dmarc_err == "timeout":
            return RawObservation(
                check_name=self.name,
                domain=domain,
                collected_at=collected_at,
                status="failed",
                error=f"timeout: failed to query _dmarc.{domain}",
            )

        dkim_found: dict[str, list[str]] = {}
        for selector in _COMMON_DKIM_SELECTORS:
            vals, _ = await _fetch_txt(resolver, f"{selector}._domainkey.{domain}")
            dkim_vals = [v for v in vals if "v=DKIM1" in v or "p=" in v]
            if dkim_vals:
                dkim_found[selector] = dkim_vals

        spf_records = sorted(t for t in root_txt if t.lower().startswith("v=spf1"))
        dmarc_records = sorted(t for t in dmarc_txt if t.lower().startswith("v=dmarc1"))

        return RawObservation(
            check_name=self.name,
            domain=domain,
            collected_at=collected_at,
            status="ok",
            data={
                "spf_records": spf_records,
                "dmarc_records": dmarc_records,
                "dkim_selectors_found": dkim_found,
            },
        )

    def analyze(self, obs: RawObservation) -> list[Finding]:
        if obs.status != "ok":
            return []

        findings: list[Finding] = []
        domain = obs.domain
        spf_records: list[str] = obs.data.get("spf_records", [])
        dmarc_records: list[str] = obs.data.get("dmarc_records", [])
        dkim_found: dict[str, list[str]] = obs.data.get("dkim_selectors_found", {})

        if not spf_records:
            findings.append(
                _make_email_finding(
                    domain=domain,
                    rule_key="missing_spf",
                    title="Missing SPF record",
                    severity="medium",
                    confidence="High",
                    evidence={"spf_records": []},
                    remediation="Publish an SPF TXT record ending in '~all' or '-all'.",
                )
            )
        else:
            spf = spf_records[0]
            if "+all" in spf.lower():
                findings.append(
                    _make_email_finding(
                        domain=domain,
                        rule_key="spf_plus_all",
                        title="Permissive SPF policy (+all) allows any host to spoof domain",
                        severity="high",
                        confidence="High",
                        evidence={"spf": spf},
                        remediation="Replace '+all' with '-all' or '~all'.",
                    )
                )
            elif "?all" in spf.lower():
                findings.append(
                    _make_email_finding(
                        domain=domain,
                        rule_key="spf_neutral_all",
                        title="Neutral SPF policy (?all) provides weak spoofing protection",
                        severity="low",
                        confidence="High",
                        evidence={"spf": spf},
                        remediation="Replace '?all' with '-all' or '~all'.",
                    )
                )

        if not dmarc_records:
            findings.append(
                _make_email_finding(
                    domain=domain,
                    rule_key="missing_dmarc",
                    title="Missing DMARC record",
                    severity="medium",
                    confidence="High",
                    evidence={"dmarc_records": []},
                    remediation="Publish a _dmarc TXT record with 'p=quarantine' or 'p=reject'.",
                )
            )
        elif "p=none" in dmarc_records[0].lower():
            findings.append(
                _make_email_finding(
                    domain=domain,
                    rule_key="dmarc_p_none",
                    title="DMARC policy is set to monitoring only (p=none)",
                    severity="medium",
                    confidence="High",
                    evidence={"dmarc": dmarc_records[0]},
                    remediation="Upgrade DMARC policy from 'p=none' to 'p=quarantine' or 'p=reject'.",
                )
            )

        if not dkim_found:
            findings.append(
                _make_email_finding(
                    domain=domain,
                    rule_key="no_common_dkim",
                    title="No DKIM record found on common selectors",
                    severity="low",
                    confidence="Low",
                    evidence={"checked_selectors": list(_COMMON_DKIM_SELECTORS)},
                    remediation="Ensure DKIM signing is enabled; ignore if a custom selector is used.",
                )
            )

        return findings
