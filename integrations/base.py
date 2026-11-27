"""Integration adapter baseline: no secrets, explicit scopes, health checks."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class IntegrationHealth:
    name: str
    ok: bool
    detail: str = ""


class IntegrationAdapter(Protocol):
    name: str
    def health(self) -> IntegrationHealth: ...
