"""Minimal agent interface. Agents receive only validated task requests."""
from __future__ import annotations

from typing import Protocol
from core.contracts import AgentManifest, TaskRequest


class Agent(Protocol):
    @property
    def manifest(self) -> AgentManifest: ...

    async def execute(self, task: TaskRequest) -> dict[str, object]: ...
