"""Pluggable check interface and central check registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone

from easm.models import Finding, RawObservation


@dataclass(frozen=True)
class CollectorContext:
    """Shared settings passed to every check collector."""

    timeout_s: float = 8.0
    user_agent: str = "ppln-easm-probe/1.4"
    scan_ref: str = "MInexwQLrD43qXnwxMrL"

    @staticmethod
    def utc_now_iso() -> str:
        """Return the current UTC time in ISO-8601 format."""
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class BaseCheck(ABC):
    """Common interface that every EASM check plugin must implement."""

    name: str

    @abstractmethod
    async def collect(self, domain: str, ctx: CollectorContext) -> RawObservation:
        """Fetch raw data from the network without doing any analysis."""

    @abstractmethod
    def analyze(self, obs: RawObservation) -> list[Finding]:
        """Turn a RawObservation into findings without doing any network I/O."""


# Global registry mapping check name -> check instance
_CHECK_REGISTRY: dict[str, BaseCheck] = {}


def register_check(check_cls: type[BaseCheck]) -> type[BaseCheck]:
    """Decorator that creates an instance of a check and registers it."""
    check = check_cls()
    if not getattr(check, "name", ""):
        raise ValueError(f"{check_cls.__name__} must define a non-empty 'name'.")
    if check.name in _CHECK_REGISTRY:
        raise ValueError(f"Check '{check.name}' is already registered.")
    _CHECK_REGISTRY[check.name] = check
    return check_cls


def get_registered_checks() -> list[BaseCheck]:
    """Return all registered checks sorted by name for deterministic execution."""
    return [_CHECK_REGISTRY[name] for name in sorted(_CHECK_REGISTRY)]


def get_check(name: str) -> BaseCheck:
    """Return a single registered check by name."""
    return _CHECK_REGISTRY[name]
