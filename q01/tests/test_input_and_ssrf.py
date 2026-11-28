"""Unit tests for domain normalization and SSRF/DNS-rebinding protection."""

from __future__ import annotations

import socket
from unittest.mock import patch

import pytest

from easm.input_norm import InvalidDomainError, normalize_domain
from easm.ssrf import SSRFBlockedError, check_ip_allowed, resolve_and_validate_host


def test_normalize_domain_valid_and_idn() -> None:
    assert normalize_domain("HTTPS://Example.COM:443/login?a=1") == "example.com"
    assert normalize_domain("example.com.") == "example.com"
    assert normalize_domain("münchen.de") == "xn--mnchen-3ya.de"


@pytest.mark.parametrize(
    "bad_input",
    [
        "",
        "   ",
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "*.example.com",
        "localhost",
        "bad domain.com",
        "not_a_domain",
    ],
)
def test_normalize_domain_rejects_invalid_inputs(bad_input: str) -> None:
    with pytest.raises(InvalidDomainError):
        normalize_domain(bad_input)


@pytest.mark.parametrize(
    "blocked_ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ],
)
def test_check_ip_allowed_blocks_non_public_ips(blocked_ip: str) -> None:
    with pytest.raises(SSRFBlockedError):
        check_ip_allowed(blocked_ip)


def test_check_ip_allowed_permits_public_ip() -> None:
    check_ip_allowed("93.184.216.34")
    check_ip_allowed("2606:2800:220:1:248:1893:25c8:1946")


def test_resolve_and_validate_host_blocks_mixed_dns_answer() -> None:
    fake_addrinfo = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443)),
    ]
    with patch("easm.ssrf.socket.getaddrinfo", return_value=fake_addrinfo):
        with pytest.raises(SSRFBlockedError):
            resolve_and_validate_host("rebind.example.com", 443)
