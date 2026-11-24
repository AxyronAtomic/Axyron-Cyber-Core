"""State-store contract and in-memory development adapter."""
from __future__ import annotations
from typing import Protocol
from core.contracts import TaskResult

class StateStore(Protocol):
    async def create_if_absent(self, result: TaskResult) -> bool: ...
    async def save(self, result: TaskResult) -> None: ...
    async def get(self, task_id: str) -> TaskResult | None: ...

class InMemoryStateStore:
    """Non-durable adapter for tests and development only."""
    def __init__(self) -> None:
        self._items: dict[str, TaskResult] = {}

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
        self._items[result.task_id] = result

    async def get(self, task_id: str) -> TaskResult | None:
        return self._items.get(task_id)

def _validate_transition(current, new) -> None:
    allowed = {
        "pending": {"running", "failed", "cancelled"},
        "running": {"succeeded", "failed", "cancelled"},
    }
    if current == new:
        return
    if new.value not in allowed.get(current.value, set()):
        raise ValueError(f"invalid task state transition: {current.value} -> {new.value}")
