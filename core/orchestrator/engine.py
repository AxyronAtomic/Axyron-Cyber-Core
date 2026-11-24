"""Bounded async task orchestrator with fail-closed authorization and scoped checkpoints."""
from __future__ import annotations
import asyncio
from datetime import datetime, timezone
from core.agent_runtime.base import Agent, AgentExecutionContext, TaskCancellationRequested
from core.contracts import TaskRequest, TaskResult, TaskStatus
from core.event_bus.bus import Event, EventBus
from core.policy_engine.decision import Authorizer
from core.state.store import CancellationPendingError, StateStore

class Orchestrator:
    def __init__(self, *, authorizer: Authorizer, state: StateStore, events: EventBus,
                 max_concurrency: int = 4, timeout_seconds: float = 60.0,
                 max_attempts: int = 1,
                 trusted_retry_agent_ids: frozenset[str] = frozenset()) -> None:
        if max_concurrency < 1 or timeout_seconds <= 0 or max_attempts < 1:
            raise ValueError("concurrency, timeout and attempts must be positive")
        if any(not isinstance(agent_id, str) or not agent_id.strip()
               for agent_id in trusted_retry_agent_ids):
            raise ValueError("trusted retry agent IDs must be non-empty strings")
        self._authorizer, self._state, self._events = authorizer, state, events
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._timeout, self._max_attempts = timeout_seconds, max_attempts
        # Retry authority belongs to local orchestrator configuration, never to
        # an agent's self-declared manifest alone.
        self._trusted_retry_agent_ids = frozenset(trusted_retry_agent_ids)
        self._agents: dict[str, Agent] = {}

    async def cancel_task(self, task_id: str) -> bool:
        """Persist a cancellation request; agents must acknowledge it cooperatively."""
        accepted = await self._state.request_cancel(task_id)
        if accepted:
            self._events.publish(Event("task.cancel_requested", task_id, {
                "task_id": task_id, "mode": "cooperative",
            }))
        return accepted

    def register(self, agent: Agent) -> None:
        manifest = agent.manifest
        if manifest.agent_id in self._agents:
            raise ValueError(f"duplicate agent id: {manifest.agent_id}")
        self._agents[manifest.agent_id] = agent

    async def submit(self, task: TaskRequest) -> TaskResult:
        started = datetime.now(timezone.utc)
        if not await self._state.create_if_absent(TaskResult(task.task_id, TaskStatus.PENDING, started_at=started)):
            raise ValueError("task_id already exists")
        agent = next((item for item in self._agents.values()
                      if task.task_type in item.manifest.supported_task_types), None)
        if agent is None:
            return await self._finish(TaskResult(task.task_id, TaskStatus.FAILED,
                error="No registered agent supports this task type.", started_at=started))
        try:
            decision = await self._authorizer.authorize(task, agent.manifest.agent_id)
        except Exception:
            return await self._finish(TaskResult(task.task_id, TaskStatus.FAILED,
                error="Authorization could not be verified; task denied.", started_at=started))
        if not decision.allowed:
            return await self._finish(TaskResult(task.task_id, TaskStatus.FAILED,
                error="Policy denied task.", started_at=started))

        async with self._semaphore:
            await self._state.save(TaskResult(task.task_id, TaskStatus.RUNNING, started_at=started))
            self._events.publish(Event("task.started", task.task_id, {"task_type": task.task_type}))
            if await self._state.is_cancel_requested(task.task_id):
                return await self._finish(TaskResult(task.task_id, TaskStatus.CANCELLED,
                    error="Task cancelled before agent execution.", started_at=started))
            # Retrying is opt-in per trusted agent manifest; cybersecurity actions
            # are assumed non-idempotent unless the agent explicitly declares otherwise.
            retry_is_trusted = (
                agent.manifest.retry_safe
                and agent.manifest.agent_id in self._trusted_retry_agent_ids
            )
            attempt_limit = self._max_attempts if retry_is_trusted else 1
            for attempt in range(1, attempt_limit + 1):
                def make_checkpoint_capability():
                    active = True
                    async def write_checkpoint(payload: dict[str, object]):
                        if not active:
                            raise RuntimeError("agent execution context is no longer active")
                        writer = getattr(self._state, "save_checkpoint", None)
                        if not callable(writer):
                            raise RuntimeError("configured state store does not support durable checkpoints")
                        record = await writer(task.task_id, payload)
                        self._events.publish(Event("task.checkpointed", task.task_id, {
                            "checkpoint_id": record.checkpoint_id,
                            "sequence": record.sequence, "digest": record.digest,
                        }))
                        return record
                    def revoke():
                        nonlocal active
                        active = False
                    return write_checkpoint, revoke

                write_checkpoint, revoke_checkpoint = make_checkpoint_capability()
                async def check_cancellation() -> bool:
                    return await self._state.is_cancel_requested(task.task_id)

                context = AgentExecutionContext(task.task_id, write_checkpoint, check_cancellation)
                try:
                    contextual = getattr(agent, "execute_with_context", None)
                    operation = contextual(task, context) if callable(contextual) else agent.execute(task)
                    output = await asyncio.wait_for(operation, timeout=self._timeout)
                    if not isinstance(output, dict):
                        raise TypeError("agent output must be a dictionary")
                    revoke_checkpoint()
                    return await self._finish(TaskResult(task.task_id, TaskStatus.SUCCEEDED,
                        output=output, started_at=started))
                except TaskCancellationRequested:
                    revoke_checkpoint()
                    return await self._finish(TaskResult(task.task_id, TaskStatus.CANCELLED,
                        error="Agent acknowledged cooperative cancellation.", started_at=started))
                except CancellationPendingError:
                    revoke_checkpoint()
                    return await self._finish(TaskResult(
                        task.task_id, TaskStatus.FAILED,
                        error=("Cancellation was requested but the agent did not acknowledge it; "
                               "external side effects require human review."),
                        started_at=started,
                    ))
                except asyncio.CancelledError:
                    revoke_checkpoint()
                    await self._finish(TaskResult(task.task_id, TaskStatus.CANCELLED,
                        error="Orchestrator coroutine cancelled; external side effects may require review.",
                        started_at=started))
                    raise
                except Exception as exc:
                    revoke_checkpoint()
                    if attempt == attempt_limit:
                        error = "Agent execution timed out." if isinstance(exc, asyncio.TimeoutError) else f"{type(exc).__name__}: agent execution failed"
                        return await self._finish(TaskResult(task.task_id, TaskStatus.FAILED,
                            error=error, started_at=started))
        raise RuntimeError("unreachable orchestration state")

    async def _finish(self, result: TaskResult) -> TaskResult:
        await self._state.save(result)
        self._events.publish(Event(f"task.{result.status.value}", result.task_id,
            {"task_id": result.task_id, "status": result.status.value}))
        return result
