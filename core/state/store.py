"""State-store contract and in-memory development adapter."""
from __future__ import annotations
from typing import Protocol
from core.contracts import CheckpointRecord, TaskResult, TaskStatus

class CheckpointStore(Protocol):
    async def save_checkpoint(self, task_id: str, payload: dict[str, object]) -> CheckpointRecord: ...
    async def list_checkpoints(self, task_id: str) -> list[CheckpointRecord]: ...
    async def verify_checkpoint(self, checkpoint: CheckpointRecord) -> bool: ...
    async def resume_from_checkpoint(self, task_id: str, checkpoint_id: str) -> TaskResult: ...

class CancellationPendingError(RuntimeError):
    """A success result cannot be committed after cancellation was requested."""


class StateStore(Protocol):
    async def create_if_absent(self, result: TaskResult) -> bool: ...
    async def save(self, result: TaskResult) -> None: ...
    async def get(self, task_id: str) -> TaskResult | None: ...
    async def request_cancel(self, task_id: str) -> bool: ...
    async def is_cancel_requested(self, task_id: str) -> bool: ...

class InMemoryStateStore:
    """Non-durable adapter for tests and development only."""
    def __init__(self) -> None:
        self._items: dict[str, TaskResult] = {}
        self._cancel_requests: set[str] = set()

    async def create_if_absent(self, result: TaskResult) -> bool:
        if result.task_id in self._items:
            return False
        self._items[result.task_id] = result
        return True

    async def save(self, result: TaskResult) -> None:
        current = self._items.get(result.task_id)
        if current is None:
            raise KeyError("task does not exist")
        _validate_transition(current.status, result.status)
        if (result.status is TaskStatus.SUCCEEDED
                and result.task_id in self._cancel_requests):
            raise CancellationPendingError(
                "cancellation was requested before task success could be committed"
            )
        self._items[result.task_id] = result

    async def get(self, task_id: str) -> TaskResult | None:
        return self._items.get(task_id)

    async def request_cancel(self, task_id: str) -> bool:
        current = self._items.get(task_id)
        if current is None or current.status not in (TaskStatus.PENDING, TaskStatus.RUNNING):
            return False
        self._cancel_requests.add(task_id)
        return True

    async def is_cancel_requested(self, task_id: str) -> bool:
        return task_id in self._cancel_requests

def _validate_transition(current, new) -> None:
    allowed = {
        "pending": {"running", "failed", "cancelled"},
        "running": {"pending", "succeeded", "failed", "cancelled"},
    }
    if current == new:
        return
    if new.value not in allowed.get(current.value, set()):
        raise ValueError(f"invalid task state transition: {current.value} -> {new.value}")
