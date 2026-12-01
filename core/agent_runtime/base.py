"""Agent interfaces and bounded execution context."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Awaitable, Callable, Protocol
from core.contracts import AgentManifest, CheckpointRecord, TaskRequest
from core.identity.models import AuthContext
from core.memory.context import MemoryContext

CheckpointWriter = Callable[[dict[str, object]], Awaitable[CheckpointRecord]]
CancellationChecker = Callable[[], Awaitable[bool]]


class TaskCancellationRequested(Exception):
    """Raised when an agent acknowledges a durable cancellation request."""


class TaskExecutionPending(Exception):
    """Raised when an external job is accepted but has not reached a terminal state."""

    def __init__(self, output: dict[str, object]) -> None:
        if not isinstance(output, dict):
            raise TypeError("pending output must be a dictionary")
        super().__init__("external task remains pending")
        self.output = output

@dataclass(frozen=True, slots=True)
class AgentExecutionContext:
    """Narrow checkpoint and cancellation capabilities; agents never receive the state-store handle."""
    task_id: str
    _write_checkpoint: CheckpointWriter
    _check_cancellation: CancellationChecker
    memory: MemoryContext | None = None
    resume_checkpoint: CheckpointRecord | None = None
    auth_context: AuthContext | None = None

    async def cancellation_requested(self) -> bool:
        """Return whether cancellation has been durably requested for this task."""
        return await self._check_cancellation()

    async def raise_if_cancelled(self) -> None:
        """Cooperative cancellation point for agents between bounded operations."""
        if await self.cancellation_requested():
            raise TaskCancellationRequested("task cancellation acknowledged by agent")

    async def checkpoint(self, payload: dict[str, object]) -> CheckpointRecord:
        await self.raise_if_cancelled()
        if not isinstance(payload, dict):
            raise TypeError("checkpoint payload must be a dictionary")
        return await self._write_checkpoint(payload)

class Agent(Protocol):
    @property
    def manifest(self) -> AgentManifest: ...
    async def execute(self, task: TaskRequest) -> dict[str, object]: ...

class CheckpointableAgent(Agent, Protocol):
    async def execute_with_context(self, task: TaskRequest, context: AgentExecutionContext) -> dict[str, object]: ...
