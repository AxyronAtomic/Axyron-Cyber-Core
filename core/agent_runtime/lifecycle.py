"""Agent lifecycle and bounded resource accounting.

The manager is deliberately in-process and fail-closed: lifecycle transitions are
explicit, counters are monotonic, and a revoked agent cannot start new work.
Process isolation remains delegated to the process sandbox for untrusted workloads.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from enum import StrEnum
from threading import RLock


class AgentLifecycle(StrEnum):
    REGISTERED = "registered"
    STARTING = "starting"
    RUNNING = "running"
    STOPPING = "stopping"
    STOPPED = "stopped"
    FAILED = "failed"
    REVOKED = "revoked"


@dataclass(frozen=True, slots=True)
class AgentResourceBudget:
    max_concurrent: int = 1
    max_executions: int = 1000
    max_runtime_seconds: float = 3600.0

    def __post_init__(self) -> None:
        if isinstance(self.max_concurrent, bool) or self.max_concurrent < 1:
            raise ValueError("max_concurrent must be positive")
        if isinstance(self.max_executions, bool) or self.max_executions < 1:
            raise ValueError("max_executions must be positive")
        if self.max_runtime_seconds <= 0:
            raise ValueError("max_runtime_seconds must be positive")


@dataclass(frozen=True, slots=True)
class AgentResourceSnapshot:
    agent_id: str
    lifecycle: AgentLifecycle
    active_executions: int
    completed_executions: int
    failed_executions: int
    total_runtime_seconds: float
    budget: AgentResourceBudget


class AgentLifecycleManager:
    """Thread-safe lifecycle state machine and resource accounting."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._states: dict[str, AgentLifecycle] = {}
        self._budgets: dict[str, AgentResourceBudget] = {}
        self._active: dict[str, int] = {}
        self._completed: dict[str, int] = {}
        self._failed: dict[str, int] = {}
        self._runtime: dict[str, float] = {}

    def register(self, agent_id: str, budget: AgentResourceBudget | None = None) -> None:
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise ValueError("agent_id must be a non-empty string")
        with self._lock:
            if agent_id in self._states:
                raise ValueError("agent is already registered")
            self._states[agent_id] = AgentLifecycle.REGISTERED
            self._budgets[agent_id] = budget or AgentResourceBudget()
            self._active[agent_id] = self._completed[agent_id] = self._failed[agent_id] = 0
            self._runtime[agent_id] = 0.0

    def transition(self, agent_id: str, target: AgentLifecycle) -> None:
        with self._lock:
            current = self._states.get(agent_id)
            if current is None:
                raise KeyError("agent is not registered")
            allowed = {
                AgentLifecycle.REGISTERED: {AgentLifecycle.STARTING, AgentLifecycle.REVOKED},
                AgentLifecycle.STARTING: {AgentLifecycle.RUNNING, AgentLifecycle.FAILED, AgentLifecycle.STOPPING},
                AgentLifecycle.RUNNING: {AgentLifecycle.STOPPING, AgentLifecycle.FAILED, AgentLifecycle.REVOKED},
                AgentLifecycle.STOPPING: {AgentLifecycle.STOPPED, AgentLifecycle.FAILED},
                AgentLifecycle.STOPPED: {AgentLifecycle.STARTING, AgentLifecycle.REVOKED},
                AgentLifecycle.FAILED: {AgentLifecycle.STARTING, AgentLifecycle.STOPPING, AgentLifecycle.REVOKED},
                AgentLifecycle.REVOKED: set(),
            }
            if target not in allowed[current]:
                raise RuntimeError(f"invalid lifecycle transition: {current} -> {target}")
            self._states[agent_id] = target

    def begin_execution(self, agent_id: str) -> float:
        with self._lock:
            if self._states.get(agent_id) not in {AgentLifecycle.RUNNING}:
                raise RuntimeError("agent is not running")
            budget = self._budgets[agent_id]
            if self._active[agent_id] >= budget.max_concurrent:
                raise RuntimeError("agent concurrency budget exhausted")
            if self._completed[agent_id] + self._active[agent_id] >= budget.max_executions:
                raise RuntimeError("agent execution budget exhausted")
            self._active[agent_id] += 1
            return time.monotonic()

    def finish_execution(self, agent_id: str, started: float, *, failed: bool) -> None:
        elapsed = max(0.0, time.monotonic() - started)
        with self._lock:
            if self._active.get(agent_id, 0) <= 0:
                raise RuntimeError("agent execution accounting underflow")
            self._active[agent_id] -= 1
            self._runtime[agent_id] += elapsed
            if self._runtime[agent_id] > self._budgets[agent_id].max_runtime_seconds:
                self._states[agent_id] = AgentLifecycle.FAILED
            if failed:
                self._failed[agent_id] += 1
            else:
                self._completed[agent_id] += 1

    def revoke(self, agent_id: str) -> None:
        with self._lock:
            if agent_id not in self._states:
                raise KeyError("agent is not registered")
            if self._states[agent_id] is AgentLifecycle.REVOKED:
                return
            if self._active[agent_id]:
                self._states[agent_id] = AgentLifecycle.REVOKED
            else:
                self._states[agent_id] = AgentLifecycle.REVOKED

    def snapshot(self, agent_id: str) -> AgentResourceSnapshot:
        with self._lock:
            if agent_id not in self._states:
                raise KeyError("agent is not registered")
            return AgentResourceSnapshot(
                agent_id=agent_id,
                lifecycle=self._states[agent_id],
                active_executions=self._active[agent_id],
                completed_executions=self._completed[agent_id],
                failed_executions=self._failed[agent_id],
                total_runtime_seconds=self._runtime[agent_id],
                budget=self._budgets[agent_id],
            )
