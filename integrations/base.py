"""Integration adapter baseline: no secrets, explicit scopes, health checks."""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True)
class IntegrationHealth:
    name: str
    ok: bool
    detail: str = ""


class IntegrationAdapter(Protocol):
    name: str
    configured: bool
    scopes: tuple[str, ...]
    def health(self) -> IntegrationHealth: ...


def validate_scopes(allowed: set[str], requested: tuple[str, ...]) -> tuple[str, ...]:
    bad = [s for s in requested if s not in allowed]
    if bad:
        raise ValueError(f"unsupported scopes: {bad}")
    return tuple(sorted(set(requested)))
