"""Agent interfaces and bounded execution context."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Awaitable, Callable, Protocol
from core.contracts import AgentManifest, CheckpointRecord, TaskRequest

CheckpointWriter = Callable[[dict[str, object]], Awaitable[CheckpointRecord]]

@dataclass(frozen=True, slots=True)
class AgentExecutionContext:
    """Narrow checkpoint capability; agents never receive the state-store handle."""
    task_id: str
    _write_checkpoint: CheckpointWriter

    async def checkpoint(self, payload: dict[str, object]) -> CheckpointRecord:
        if not isinstance(payload, dict):
            raise TypeError("checkpoint payload must be a dictionary")
        return await self._write_checkpoint(payload)

class Agent(Protocol):
    @property
    def manifest(self) -> AgentManifest: ...
    async def execute(self, task: TaskRequest) -> dict[str, object]: ...

class CheckpointableAgent(Agent, Protocol):
    async def execute_with_context(self, task: TaskRequest, context: AgentExecutionContext) -> dict[str, object]: ...
