"""Pluggable TLS/SSL certificate security check."""

from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import datetime
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa

from easm.models import Confidence, Finding, RawObservation, Severity, make_finding_id
from easm.registry import BaseCheck, CollectorContext, register_check
from easm.ssrf import SSRFBlockedError, resolve_and_validate_host


def _make_tls_finding(
    domain: str,
    rule_key: str,
    title: str,
    severity: Severity,
    confidence: Confidence,
    evidence: dict[str, Any],
    remediation: str,
) -> Finding:
    """Small helper to avoid repeating Finding fields."""
    return Finding(
        id=make_finding_id("tls", domain, rule_key),
        title=title,
        severity=severity,
        confidence=confidence,
        evidence=evidence,
        remediation=remediation,
        check="tls",
    )


def _read_public_key_info(cert: x509.Certificate) -> tuple[str, int | None]:
    """Extract key algorithm name and bit size from an X.509 certificate."""
    pub_key = cert.public_key()
    if isinstance(pub_key, rsa.RSAPublicKey):
        return "RSA", pub_key.key_size
    if isinstance(pub_key, ec.EllipticCurvePublicKey):
        return "ECDSA", pub_key.curve.key_size
    if isinstance(pub_key, dsa.DSAPublicKey):
        return "DSA", pub_key.key_size
    return type(pub_key).__name__, None


def _fetch_tls_cert_sync(domain: str, port: int, timeout_s: float) -> dict[str, Any]:
    """Resolve host safely, connect to pinned IP, and read TLS cert metadata."""
    targets = resolve_and_validate_host(domain, port)
    pinned_ip = targets[0].ip

    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = True
    ssl_ctx.verify_mode = ssl.CERT_REQUIRED

    # Connect to the validated IP directly so DNS cannot change mid-flight
    sock = socket.create_connection((pinned_ip, port), timeout=timeout_s)
    try:
        with ssl_ctx.wrap_socket(sock, server_hostname=domain) as tls_sock:
            der_cert = tls_sock.getpeercert(binary_form=True)
            tls_version = tls_sock.version() or "unknown"
            cipher_info = tls_sock.cipher()
    finally:
        sock.close()

    if der_cert is None:
        raise ssl.SSLError("Server did not return a TLS certificate.")

    cert = x509.load_der_x509_certificate(der_cert)
    key_type, key_size = _read_public_key_info(cert)
    sig_alg = (
        cert.signature_hash_algorithm.name.lower()
        if cert.signature_hash_algorithm is not None
        else "unknown"
    )

    return {
        "connected_ip": pinned_ip,
        "tls_version": tls_version,
        "cipher": cipher_info[0] if cipher_info else "unknown",
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": cert.not_valid_before_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key_type": key_type,
        "key_size": key_size,
        "signature_algorithm": sig_alg,
    }


@register_check
class TLSCheck(BaseCheck):
    """Checks TLS protocol version, certificate expiry, and key/signature strength."""

    name = "tls"

    async def collect(self, domain: str, ctx: CollectorContext) -> RawObservation:
        collected_at = ctx.utc_now_iso()
        try:
            data = await asyncio.wait_for(
                asyncio.to_thread(_fetch_tls_cert_sync, domain, 443, ctx.timeout_s),
                timeout=ctx.timeout_s + 1.0,
            )
            return RawObservation(
                check_name=self.name,
                domain=domain,
                collected_at=collected_at,
                status="ok",
                data=data,
            )
        except SSRFBlockedError as exc:
            error_msg = f"ssrf_blocked: {exc}"
        except (TimeoutError, socket.timeout):
            error_msg = "timeout: TLS handshake timed out on port 443"
        except (ssl.SSLError, OSError) as exc:
            error_msg = f"tls_connection_failed: {exc}"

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
        d = obs.data
        domain = obs.domain

        # Always compare expiry against collection time, never wall-clock time
        collected_dt = datetime.fromisoformat(obs.collected_at.replace("Z", "+00:00"))
        not_after_dt = datetime.fromisoformat(str(d["not_after"]).replace("Z", "+00:00"))
        days_left = int((not_after_dt - collected_dt).total_seconds() // 86400)

        if days_left < 0:
            findings.append(
                _make_tls_finding(
                    domain=domain,
                    rule_key="cert_expired",
                    title="TLS certificate has expired",
                    severity="high",
                    confidence="High",
                    evidence={"not_after": d["not_after"], "collected_at": obs.collected_at},
                    remediation="Renew and deploy a valid TLS certificate immediately.",
                )
            )
        elif days_left <= 30:
            findings.append(
                _make_tls_finding(
                    domain=domain,
                    rule_key="cert_expiring_soon",
                    title=f"TLS certificate expires in {days_left} days",
                    severity="medium",
                    confidence="High",
                    evidence={"not_after": d["not_after"], "days_remaining": days_left},
                    remediation="Renew the TLS certificate before it expires.",
                )
            )

        tls_version = str(d.get("tls_version", ""))
        if tls_version in {"TLSv1", "TLSv1.1", "SSLv3"}:
            findings.append(
                _make_tls_finding(
                    domain=domain,
                    rule_key="weak_tls_version",
                    title=f"Deprecated TLS protocol negotiated ({tls_version})",
                    severity="high",
                    confidence="High",
                    evidence={"tls_version": tls_version, "cipher": d.get("cipher")},
                    remediation="Disable TLS 1.0/1.1 and allow only TLS 1.2 or TLS 1.3.",
                )
            )

        key_type = str(d.get("key_type", ""))
        key_size = d.get("key_size")
        if isinstance(key_size, int):
            weak_rsa = key_type == "RSA" and key_size < 2048
            weak_ec = key_type == "ECDSA" and key_size < 256
            if weak_rsa or weak_ec:
                findings.append(
                    _make_tls_finding(
                        domain=domain,
                        rule_key="weak_key_size",
                        title=f"Weak TLS public key size ({key_type} {key_size}-bit)",
                        severity="high",
                        confidence="High",
                        evidence={"key_type": key_type, "key_size": key_size},
                        remediation="Use at least 2048-bit RSA or 256-bit ECDSA keys.",
                    )
                )

        sig_alg = str(d.get("signature_algorithm", "")).lower()
        if sig_alg in {"md5", "sha1"}:
            findings.append(
                _make_tls_finding(
                    domain=domain,
                    rule_key="weak_sig_alg",
                    title=f"Weak certificate signature algorithm ({sig_alg})",
                    severity="high",
                    confidence="High",
                    evidence={"signature_algorithm": sig_alg},
                    remediation="Re-issue the certificate using SHA-256 or stronger.",
                )
            )

        return findings
