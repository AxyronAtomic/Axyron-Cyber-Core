"""Fail-closed authorization contract for runtime actions."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Protocol
from core.contracts import TaskRequest


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool
    reason: str


class Authorizer(Protocol):
    async def authorize(self, task: TaskRequest, agent_id: str, **kwargs) -> PolicyDecision: ...
    async def revalidate(self, task: TaskRequest, agent_id: str, **kwargs) -> PolicyDecision: ...


class DenyAllAuthorizer:
    async def authorize(self, task: TaskRequest, agent_id: str, **kwargs) -> PolicyDecision:
        return PolicyDecision(False, "No active security policy adapter is configured; deny by default.")

    async def revalidate(self, task: TaskRequest, agent_id: str, **kwargs) -> PolicyDecision:
        return PolicyDecision(False, "No active security policy adapter is configured; deny by default.")
