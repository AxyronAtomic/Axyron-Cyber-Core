"""State-store interface and in-memory development adapter."""
from __future__ import annotations

from typing import Protocol
from core.contracts import TaskResult


class StateStore(Protocol):
    async def save(self, result: TaskResult) -> None: ...
    async def get(self, task_id: str) -> TaskResult | None: ...


class InMemoryStateStore:
    def __init__(self) -> None:
        self._items: dict[str, TaskResult] = {}

    async def save(self, result: TaskResult) -> None:
        self._items[result.task_id] = result

    async def get(self, task_id: str) -> TaskResult | None:
        return self._items.get(task_id)
