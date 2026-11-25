"""Controlled continuous SOC polling runner.

This layer turns the bounded SOCPollController into a stoppable loop without
adding implicit retries or unbounded sleeps. Single-flight protection is
process-local: one runner at a time may poll a given (principal, source) pair
within this Python process. Cross-process leader election remains a deployment
responsibility until a durable lease is added.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import Event, Lock
from time import monotonic, sleep
from typing import Callable

from .scheduler import SOCSourceSchedule, SOCPollController, SOCPollOutcome
from .source import SOCAlertSource


_LOCK_GUARD = Lock()
_ACTIVE_KEYS: set[tuple[str, str]] = set()


@dataclass(frozen=True, slots=True)
class SOCSourceRunnerConfig:
    max_iterations: int | None = None
    max_runtime_seconds: float | None = None
    idle_sleep_seconds: float = 1.0

    def __post_init__(self) -> None:
        if self.max_iterations is not None and (
            isinstance(self.max_iterations, bool)
            or not isinstance(self.max_iterations, int)
            or self.max_iterations < 1
        ):
            raise ValueError("max_iterations must be a positive integer or None")
        if self.max_runtime_seconds is not None and (
            isinstance(self.max_runtime_seconds, bool)
            or not isinstance(self.max_runtime_seconds, (int, float))
            or self.max_runtime_seconds <= 0
        ):
            raise ValueError("max_runtime_seconds must be positive or None")
        if (
            isinstance(self.idle_sleep_seconds, bool)
            or not isinstance(self.idle_sleep_seconds, (int, float))
            or self.idle_sleep_seconds <= 0
        ):
            raise ValueError("idle_sleep_seconds must be positive")


@dataclass(frozen=True, slots=True)
class SOCSourceRunSummary:
    iterations: int
    polls: int
    successful_polls: int
    failed_polls: int
    stopped: bool


class SOCSourceRunner:
    """Run one source continuously with explicit stop and bounded lifetime."""

    def __init__(
        self,
        *,
        controller: SOCPollController,
        source: SOCAlertSource,
        task_id: str,
        principal_id: str,
        agent_id: str,
        schedule: SOCSourceSchedule,
        config: SOCSourceRunnerConfig | None = None,
        stop_event: Event | None = None,
        sleeper: Callable[[float], None] = sleep,
        monotonic_clock: Callable[[], float] = monotonic,
    ) -> None:
        if not isinstance(controller, SOCPollController):
            raise TypeError("controller must be a SOCPollController")
        source_id = getattr(source, "source_id", None)
        if not isinstance(source_id, str) or not source_id.strip():
            raise TypeError("source must expose a non-empty source_id")
        if not isinstance(schedule, SOCSourceSchedule):
            raise TypeError("schedule must be a SOCSourceSchedule")
        if not callable(sleeper) or not callable(monotonic_clock):
            raise TypeError("sleeper and monotonic_clock must be callable")
        self._controller = controller
        self._source = source
        self._task_id = task_id
        self._principal_id = principal_id
        self._agent_id = agent_id
        self._schedule = schedule
        self._config = config or SOCSourceRunnerConfig()
        self._stop_event = stop_event or Event()
        self._sleeper = sleeper
        self._monotonic = monotonic_clock
        self._key = (principal_id, source_id)
        self._owned = False

    @property
    def key(self) -> tuple[str, str]:
        return self._key

    def stop(self) -> None:
        self._stop_event.set()

    def _acquire_single_flight(self) -> None:
        with _LOCK_GUARD:
            if self._key in _ACTIVE_KEYS:
                raise RuntimeError(
                    f"SOC source runner already active for principal/source {self._key!r}"
                )
            _ACTIVE_KEYS.add(self._key)
            self._owned = True

    def _release_single_flight(self) -> None:
        if not self._owned:
            return
        with _LOCK_GUARD:
            _ACTIVE_KEYS.discard(self._key)
            self._owned = False

    def run(self) -> SOCSourceRunSummary:
        self._acquire_single_flight()
        started = self._monotonic()
        iterations = polls = successes = failures = 0
        stopped = False
        try:
            while not self._stop_event.is_set():
                if (
                    self._config.max_iterations is not None
                    and iterations >= self._config.max_iterations
                ):
                    break
                if (
                    self._config.max_runtime_seconds is not None
                    and self._monotonic() - started >= self._config.max_runtime_seconds
                ):
                    break

                outcome = self._controller.run_once(
                    source=self._source,
                    task_id=self._task_id,
                    principal_id=self._principal_id,
                    agent_id=self._agent_id,
                    schedule=self._schedule,
                )
                iterations += 1
                if outcome.polled:
                    polls += 1
                    if outcome.success:
                        successes += 1
                    else:
                        failures += 1

                if self._stop_event.is_set():
                    stopped = True
                    break

                wait_seconds = max(
                    0.0,
                    (outcome.next_poll_at - self._controller._clock()).total_seconds(),
                )
                if not outcome.polled:
                    wait_seconds = min(wait_seconds, self._config.idle_sleep_seconds)
                if wait_seconds > 0:
                    self._sleeper(wait_seconds)

            stopped = stopped or self._stop_event.is_set()
            return SOCSourceRunSummary(
                iterations=iterations,
                polls=polls,
                successful_polls=successes,
                failed_polls=failures,
                stopped=stopped,
            )
        finally:
            self._release_single_flight()
