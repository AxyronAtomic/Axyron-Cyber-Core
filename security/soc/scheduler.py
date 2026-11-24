"""Bounded SOC polling controller with explicit backoff and rate-limit handling.

The controller is intentionally not a daemon. An external service/loop calls
run_once; the controller decides whether a source is due and records
in-memory scheduling state. Durable source cursors remain owned by
SOCSourceMonitor, so a failed poll never advances the ingestion cursor.

Transport errors may carry Retry-After metadata from the HTTPS connector. That
metadata is treated as an advisory delay, bounded by the configured maximum;
the controller never sleeps or retries inside the same call.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

from .http_source import SOCConnectorTransportError
from .source import SOCAlertSource, SOCMonitorResult, SOCSourceMonitor


@dataclass(frozen=True, slots=True)
class SOCSourceSchedule:
    """Validated scheduling policy for one source."""

    interval_seconds: float = 30.0
    max_backoff_seconds: float = 900.0
    max_consecutive_failures: int = 8
    batch_limit: int = 100

    def __post_init__(self) -> None:
        for name, value in (
            ("interval_seconds", self.interval_seconds),
            ("max_backoff_seconds", self.max_backoff_seconds),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
                raise ValueError(f"{name} must be a positive number")
        if self.max_backoff_seconds < self.interval_seconds:
            raise ValueError("max_backoff_seconds must be >= interval_seconds")
        if (
            isinstance(self.max_consecutive_failures, bool)
            or not isinstance(self.max_consecutive_failures, int)
            or not 1 <= self.max_consecutive_failures <= 1000
        ):
            raise ValueError("max_consecutive_failures must be between 1 and 1000")
        if (
            isinstance(self.batch_limit, bool)
            or not isinstance(self.batch_limit, int)
            or not 1 <= self.batch_limit <= 500
        ):
            raise ValueError("batch_limit must be between 1 and 500")


@dataclass(frozen=True, slots=True)
class SOCSourceRuntimeState:
    principal_id: str
    source_id: str
    consecutive_failures: int
    next_poll_at: datetime
    last_success_at: datetime | None
    last_error: str | None


@dataclass(frozen=True, slots=True)
class SOCPollOutcome:
    source_id: str
    principal_id: str
    polled: bool
    success: bool
    next_poll_at: datetime
    consecutive_failures: int
    monitor_result: SOCMonitorResult | None = None
    error: Exception | None = None


class SOCPollController:
    """Decide when a source is due and apply bounded failure backoff.

    State is deliberately keyed by principal and source. The durable source
    cursor remains in SQLite and is advanced only by SOCSourceMonitor after
    successful ingestion.
    """

    def __init__(
        self,
        *,
        monitor: SOCSourceMonitor,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(monitor, SOCSourceMonitor):
            raise TypeError("monitor must be a SOCSourceMonitor")
        self._monitor = monitor
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._store = monitor._store
        self._state: dict[tuple[str, str], SOCSourceRuntimeState] = {}

    def state(
        self, *, principal_id: str, source_id: str
    ) -> SOCSourceRuntimeState | None:
        key = (principal_id, source_id)
        cached = self._state.get(key)
        if cached is not None:
            return cached
        durable = self._store.get_source_runtime(
            principal_id=principal_id, source_id=source_id
        )
        if durable is None:
            return None
        state = SOCSourceRuntimeState(
            principal_id=principal_id,
            source_id=source_id,
            consecutive_failures=durable["consecutive_failures"],
            next_poll_at=durable["next_poll_at"],
            last_success_at=durable["last_success_at"],
            last_error=durable["last_error"],
        )
        self._state[key] = state
        return state

    def run_once(
        self,
        *,
        source: SOCAlertSource,
        task_id: str,
        principal_id: str,
        agent_id: str,
        schedule: SOCSourceSchedule,
    ) -> SOCPollOutcome:
        source_id = getattr(source, "source_id", None)
        if not isinstance(source_id, str) or not source_id.strip():
            raise TypeError("source must expose a non-empty source_id")
        if not isinstance(schedule, SOCSourceSchedule):
            raise TypeError("schedule must be a SOCSourceSchedule")

        now = self._clock()
        if now.tzinfo is None:
            raise ValueError("clock must return a timezone-aware datetime")

        key = (principal_id, source_id)
        previous = self.state(principal_id=principal_id, source_id=source_id)
        if previous is not None and now < previous.next_poll_at:
            return SOCPollOutcome(
                source_id=source_id,
                principal_id=principal_id,
                polled=False,
                success=False,
                next_poll_at=previous.next_poll_at,
                consecutive_failures=previous.consecutive_failures,
            )

        try:
            result = self._monitor.poll_once(
                source=source,
                task_id=task_id,
                principal_id=principal_id,
                agent_id=agent_id,
                limit=schedule.batch_limit,
            )
        except Exception as exc:
            failures = 1 if previous is None else previous.consecutive_failures + 1
            failures = min(failures, schedule.max_consecutive_failures)
            exponent = failures - 1
            delay = min(
                schedule.max_backoff_seconds,
                schedule.interval_seconds * (2 ** exponent),
            )
            if isinstance(exc, SOCConnectorTransportError):
                retry_after = exc.retry_after_seconds
                if retry_after is not None:
                    delay = min(schedule.max_backoff_seconds, max(delay, retry_after))
            next_poll_at = now + timedelta(seconds=delay)
            state = SOCSourceRuntimeState(
                principal_id=principal_id,
                source_id=source_id,
                consecutive_failures=failures,
                next_poll_at=next_poll_at,
                last_success_at=previous.last_success_at if previous else None,
                last_error=type(exc).__name__ + ": " + str(exc),
            )
            self._state[key] = state
            self._store.save_source_runtime(
                principal_id=principal_id,
                source_id=source_id,
                consecutive_failures=failures,
                next_poll_at=next_poll_at,
                last_success_at=state.last_success_at,
                last_error=state.last_error,
            )
            return SOCPollOutcome(
                source_id=source_id,
                principal_id=principal_id,
                polled=True,
                success=False,
                next_poll_at=next_poll_at,
                consecutive_failures=failures,
                error=exc,
            )

        next_poll_at = now + timedelta(seconds=schedule.interval_seconds)
        state = SOCSourceRuntimeState(
            principal_id=principal_id,
            source_id=source_id,
            consecutive_failures=0,
            next_poll_at=next_poll_at,
            last_success_at=now,
            last_error=None,
        )
        self._state[key] = state
        self._store.save_source_runtime(
            principal_id=principal_id,
            source_id=source_id,
            consecutive_failures=0,
            next_poll_at=next_poll_at,
            last_success_at=now,
            last_error=None,
        )
        return SOCPollOutcome(
            source_id=source_id,
            principal_id=principal_id,
            polled=True,
            success=True,
            next_poll_at=next_poll_at,
            consecutive_failures=0,
            monitor_result=result,
        )
