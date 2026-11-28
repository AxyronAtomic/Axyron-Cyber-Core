"""Small in-process event bus; subscribers receive immutable event envelopes."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import RLock
from typing import Any, Callable
from uuid import uuid4


@dataclass(frozen=True, slots=True)
class Event:
    name: str
    correlation_id: str
    payload: dict[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: str(uuid4()))
    occurred_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class EventBus:
    def __init__(self) -> None:
        self._subscribers: dict[str, list[Callable[[Event], None]]] = {}
        self._lock = RLock()
        self.events: list[Event] = []

    def subscribe(self, event_name: str, handler: Callable[[Event], None]) -> None:
        if not event_name.strip() or not callable(handler):
            raise ValueError("event_name and callable handler are required")
        with self._lock:
            self._subscribers.setdefault(event_name, []).append(handler)

    def publish(self, event: Event) -> None:
        with self._lock:
            self.events.append(event)
            handlers = tuple(self._subscribers.get(event.name, ()))
        for handler in handlers:
            handler(event)
