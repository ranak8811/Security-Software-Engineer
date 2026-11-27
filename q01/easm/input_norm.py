"""Domain input normalization and strict validation."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class InvalidDomainError(ValueError):
    """Raised when user input is not a valid public-style domain name."""


def _is_ip_literal(value: str) -> bool:
    stripped = value.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        return False


def normalize_domain(raw_input: str) -> str:
    """Normalize a domain/URL string and reject IPs, wildcards, and malformed names."""
    text = raw_input.strip()
    if not text:
        raise InvalidDomainError("Domain input is empty.")

    if "*" in text:
        raise InvalidDomainError(f"Wildcard domains are not allowed: {raw_input!r}")

    if any(ch.isspace() for ch in text):
        raise InvalidDomainError(f"Whitespace is not allowed in domain: {raw_input!r}")

    candidate = text if "://" in text else f"http://{text}"
    parsed = urlsplit(candidate)
    host = parsed.hostname

    if not host:
        raise InvalidDomainError(f"Could not extract hostname from: {raw_input!r}")

    host = host.rstrip(".").lower()
    if not host:
        raise InvalidDomainError(f"Empty hostname after normalization: {raw_input!r}")

    if _is_ip_literal(host):
        raise InvalidDomainError(f"IP addresses are not allowed: {raw_input!r}")

    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidDomainError(f"Invalid IDN domain {raw_input!r}: {exc}") from exc

    if len(ascii_host) > 253:
        raise InvalidDomainError(f"Domain exceeds 253 characters: {ascii_host!r}")

    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise InvalidDomainError(
            f"Domain must contain at least two labels (e.g. example.com): {raw_input!r}"
        )

    for label in labels:
        if not _LABEL_RE.match(label):
            raise InvalidDomainError(
                f"Malformed domain label {label!r} in {raw_input!r}"
            )

    return ascii_host
