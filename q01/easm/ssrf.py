"""SSRF protection and connect-time IP validation (anti-DNS-rebinding)."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass

_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")


class SSRFBlockedError(Exception):
    """Raised when a host resolves to a disallowed internal/special IP address."""


@dataclass(frozen=True)
class ResolvedTarget:
    """Validated IP address pinned at resolution time."""

    host: str
    port: int
    ip: str
    family: int


def check_ip_allowed(ip_str: str) -> None:
    """Raise SSRFBlockedError if the IP is private, loopback, link-local, CGNAT, or multicast."""
    try:
        addr = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError as exc:
        raise SSRFBlockedError(f"Unparseable IP address: {ip_str!r}") from exc

    # Unwrap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 -> 127.0.0.1)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if (
        addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        raise SSRFBlockedError(f"Blocked non-public IP address: {ip_str}")

    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET:
        raise SSRFBlockedError(f"Blocked CGNAT IP address: {ip_str}")


def resolve_and_validate_host(host: str, port: int) -> list[ResolvedTarget]:
    """Resolve host via DNS and validate EVERY returned IP before connecting."""
    # First reject if host itself is already a literal IP
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        check_ip_allowed(host.strip("[]"))
        raise SSRFBlockedError(f"Direct IP targets are disallowed: {host}")

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise OSError(f"DNS resolution failed for {host}: {exc}") from exc

    if not infos:
        raise OSError(f"No address records returned for {host}")

    targets: list[ResolvedTarget] = []
    seen_ips: set[str] = set()

    for family, _socktype, _proto, _canonname, sockaddr in infos:
        ip_str = str(sockaddr[0])
        check_ip_allowed(ip_str)
        if ip_str not in seen_ips:
            seen_ips.add(ip_str)
            targets.append(
                ResolvedTarget(host=host, port=port, ip=ip_str, family=int(family))
            )

    return targets
