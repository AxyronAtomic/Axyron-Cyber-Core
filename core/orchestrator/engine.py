"""Bounded async task orchestrator with mandatory fail-closed authorization."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from core.agent_runtime.base import Agent
from core.contracts import TaskRequest, TaskResult, TaskStatus
from core.event_bus.bus import Event, EventBus
from core.policy_engine.decision import Authorizer
from core.state.store import StateStore


class Orchestrator:
    def __init__(
        self,
        *,
        authorizer: Authorizer,
        state: StateStore,
        events: EventBus,
        max_concurrency: int = 4,
        timeout_seconds: float = 60.0,
        max_attempts: int = 1,
    ) -> None:
        if max_concurrency < 1 or timeout_seconds <= 0 or max_attempts < 1:
            raise ValueError("concurrency, timeout and attempts must be positive")
        self._authorizer = authorizer
        self._state = state
        self._events = events
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._timeout = timeout_seconds
        self._max_attempts = max_attempts
        self._agents: dict[str, Agent] = {}

    def register(self, agent: Agent) -> None:
        manifest = agent.manifest
        if manifest.agent_id in self._agents:
            raise ValueError(f"duplicate agent id: {manifest.agent_id}")
        self._agents[manifest.agent_id] = agent

    async def submit(self, task: TaskRequest) -> TaskResult:
        started = datetime.now(timezone.utc)
        # Refuse accidental replay/overwrite of an existing task identifier.
        if await self._state.get(task.task_id) is not None:
            raise ValueError("task_id already exists")

        agent = next(
            (item for item in self._agents.values()
             if task.task_type in item.manifest.supported_task_types),
            None,
        )
        if agent is None:
            return await self._finish(TaskResult(
                task.task_id, TaskStatus.FAILED,
                error="No registered agent supports this task type.",
                started_at=started,
            ))

        decision = await self._authorizer.authorize(task, agent.manifest.agent_id)
        if not decision.allowed:
            return await self._finish(TaskResult(
                task.task_id, TaskStatus.FAILED,
                error="Policy denied task.", started_at=started,
            ))

        async with self._semaphore:
            running = TaskResult(
                task.task_id, TaskStatus.RUNNING, started_at=started
            )
            await self._state.save(running)
            self._events.publish(Event(
                "task.started", task.task_id, {"task_type": task.task_type}
            ))

            for attempt in range(1, self._max_attempts + 1):
                try:
                    output = await asyncio.wait_for(
                        agent.execute(task), timeout=self._timeout
                    )
                    if not isinstance(output, dict):
                        raise TypeError("agent output must be a dictionary")
                    return await self._finish(TaskResult(
                        task.task_id, TaskStatus.SUCCEEDED,
                        output=output, started_at=started,
                    ))
                except asyncio.CancelledError:
                    await self._finish(TaskResult(
                        task.task_id, TaskStatus.CANCELLED,
                        error="Task cancelled.", started_at=started,
                    ))
                    raise
                except Exception as exc:
                    if attempt == self._max_attempts:
                        error = (
                            "Agent execution timed out."
                            if isinstance(exc, asyncio.TimeoutError)
                            else f"{type(exc).__name__}: agent execution failed"
                        )
                        return await self._finish(TaskResult(
                            task.task_id, TaskStatus.FAILED,
                            error=error, started_at=started,
                        ))
        raise RuntimeError("unreachable orchestration state")

    async def _finish(self, result: TaskResult) -> TaskResult:
        await self._state.save(result)
        # Event payloads contain no exception text, policy reason or task output.
        self._events.publish(Event(
            f"task.{result.status.value}",
            result.task_id,
            {"task_id": result.task_id, "status": result.status.value},
        ))
        return result
