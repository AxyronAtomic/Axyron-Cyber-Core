"""Bounded async task orchestrator with mandatory Security Kernel authorization."""
from __future__ import annotations
import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
from core.agent_runtime.base import Agent, AgentExecutionContext, TaskCancellationRequested
from core.contracts import AgentManifest, TaskRequest, TaskResult, TaskStatus
from core.event_bus.bus import Event, EventBus
from core.identity.models import AuthContext
from core.policy_engine.decision import Authorizer
from core.state.store import CancellationPendingError, StateStore
from core.memory.context import OperationalMemoryContextBuilder
from core.memory.store import SQLiteOperationalMemoryStore
from security.soc.triage import SOCTriageEngine

@dataclass(frozen=True, slots=True)
class _AgentRegistration:
    agent: Agent
    manifest: AgentManifest

class Orchestrator:
    def __init__(self, *, authorizer: Authorizer, state: StateStore, events: EventBus, max_concurrency: int = 4, timeout_seconds: float = 60.0, max_attempts: int = 1, trusted_retry_agent_ids: frozenset[str] = frozenset(), memory_store: SQLiteOperationalMemoryStore | None = None, soc_triage: SOCTriageEngine | None = None) -> None:
        if max_concurrency < 1 or timeout_seconds <= 0 or max_attempts < 1: raise ValueError("concurrency, timeout and attempts must be positive")
        if any(not isinstance(agent_id, str) or not agent_id.strip() for agent_id in trusted_retry_agent_ids): raise ValueError("trusted retry agent IDs must be non-empty strings")
        self._authorizer,self._state,self._events=authorizer,state,events
        self._semaphore=asyncio.Semaphore(max_concurrency); self._timeout,self._max_attempts=timeout_seconds,max_attempts
        self._trusted_retry_agent_ids=frozenset(trusted_retry_agent_ids); self._agents:dict[str,_AgentRegistration]={}
        self._memory_builder=OperationalMemoryContextBuilder(memory_store) if memory_store is not None else None
        if soc_triage is not None and not isinstance(soc_triage, SOCTriageEngine): raise TypeError("soc_triage must be an SOCTriageEngine")
        self._soc_triage=soc_triage

    def unregister(self, agent_id: str) -> bool:
        """Remove an agent from the trusted registry; future dispatches fail closed."""
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise ValueError("agent_id must be a non-empty string")
        removed=self._agents.pop(agent_id, None) is not None
        if removed:
            revoke_agent=getattr(self._authorizer,"revoke_agent",None)
            if callable(revoke_agent): revoke_agent(agent_id)
        return removed

    async def cancel_task(self, task_id: str) -> bool:
        accepted=await self._state.request_cancel(task_id)
        if accepted: self._events.publish(Event("task.cancel_requested",task_id,{"task_id":task_id,"mode":"cooperative"}))
        return accepted

    def register(self, agent: Agent) -> None:
        manifest=agent.manifest
        if manifest.agent_id in self._agents: raise ValueError(f"duplicate agent id: {manifest.agent_id}")
        self._agents[manifest.agent_id]=_AgentRegistration(agent=agent, manifest=manifest)
        register_agent=getattr(self._authorizer,"register_agent",None)
        if callable(register_agent): register_agent(manifest)

    async def submit(self, task: TaskRequest, *, auth_context: AuthContext | None = None,
                     approval_id: str | None = None) -> TaskResult:
        started=datetime.now(timezone.utc)
        if not await self._state.create_if_absent(TaskResult(task.task_id,TaskStatus.PENDING,started_at=started)): raise ValueError("task_id already exists")
        if self._soc_triage is not None:
            validator=getattr(self._authorizer,"validate_auth_context",None)
            if auth_context is None or not callable(validator) or not validator(auth_context, task.requested_by):
                return await self._finish(TaskResult(
                    task.task_id,TaskStatus.FAILED,
                    error="SOC-enabled orchestration requires a valid authenticated context matching the requested principal.",
                    started_at=started,
                ))
        registration=next((item for item in self._agents.values() if task.task_type in item.manifest.supported_task_types),None)
        if registration is None: return await self._finish(TaskResult(task.task_id,TaskStatus.FAILED,error="No registered agent supports this task type.",started_at=started))
        agent=registration.agent
        manifest=registration.manifest
        if agent.manifest != manifest:
            return await self._finish(TaskResult(task.task_id,TaskStatus.FAILED,error="Registered agent identity/manifest changed after registration; task denied.",started_at=started))
        try:
            decision=await self._authorizer.authorize(
                task,
                manifest.agent_id,
                auth_context=auth_context,
                approval_id=approval_id,
                agent_manifest=manifest,
            )
        except Exception:
            return await self._finish(TaskResult(
                task.task_id,
                TaskStatus.FAILED,
                error="Authorization could not be verified; task denied.",
                started_at=started,
            ))
        if not decision.allowed: return await self._finish(TaskResult(task.task_id,TaskStatus.FAILED,error=decision.reason,started_at=started))
        async with self._semaphore:
            await self._state.save(TaskResult(task.task_id,TaskStatus.RUNNING,started_at=started)); self._events.publish(Event("task.started",task.task_id,{"task_type":task.task_type}))
            if await self._state.is_cancel_requested(task.task_id): return await self._finish(TaskResult(task.task_id,TaskStatus.CANCELLED,error="Task cancelled before agent execution.",started_at=started))
            retry_is_trusted=manifest.retry_safe and manifest.agent_id in self._trusted_retry_agent_ids; attempt_limit=self._max_attempts if retry_is_trusted else 1
            for attempt in range(1,attempt_limit+1):
                try:
                    dispatch_check=await self._authorizer.revalidate(task,manifest.agent_id, agent_manifest=manifest)
                except Exception:
                    return await self._finish(TaskResult(task.task_id,TaskStatus.FAILED,error="Dispatch authorization could not be verified; task denied.",started_at=started))
                if not dispatch_check.allowed:
                    return await self._finish(TaskResult(task.task_id,TaskStatus.FAILED,error=dispatch_check.reason,started_at=started))
                current_registration=self._agents.get(manifest.agent_id)
                if current_registration is not registration:
                    return await self._finish(TaskResult(task.task_id,TaskStatus.FAILED,error="Agent was revoked or replaced before dispatch; task denied.",started_at=started))
                if agent.manifest != manifest:
                    return await self._finish(TaskResult(task.task_id,TaskStatus.FAILED,error="Registered agent identity/manifest changed before dispatch; task denied.",started_at=started))
                def make_checkpoint_capability():
                    active=True
                    async def write_checkpoint(payload:dict[str,object]):
                        if not active: raise RuntimeError("agent execution context is no longer active")
                        writer=getattr(self._state,"save_checkpoint",None)
                        if not callable(writer): raise RuntimeError("configured state store does not support durable checkpoints")
                        record=await writer(task.task_id,payload); self._events.publish(Event("task.checkpointed",task.task_id,{"checkpoint_id":record.checkpoint_id,"sequence":record.sequence,"digest":record.digest})); return record
                    def revoke():
                        nonlocal active; active=False
                    return write_checkpoint,revoke
                write_checkpoint,revoke_checkpoint=make_checkpoint_capability()
                async def check_cancellation()->bool: return await self._state.is_cancel_requested(task.task_id)
                memory_context=None
                if self._memory_builder is not None and auth_context is not None:
                    try:
                        memory_context=await self._memory_builder.build(
                            query=f"{task.task_type} {task.target}"[:512],
                            principal_id=auth_context.principal.principal_id,
                            exclude_task_id=task.task_id,
                        )
                    except Exception:
                        revoke_checkpoint()
                        return await self._finish(TaskResult(
                            task.task_id,TaskStatus.FAILED,
                            error="Operational memory retrieval could not be verified; task denied.",
                            started_at=started,
                        ))
                context=AgentExecutionContext(task.task_id,write_checkpoint,check_cancellation,memory_context)
                try:
                    contextual=getattr(agent,"execute_with_context",None); operation=contextual(task,context) if callable(contextual) else agent.execute(task)
                    output=await asyncio.wait_for(operation,timeout=self._timeout)
                    if not isinstance(output,dict): raise TypeError("agent output must be a dictionary")
                    if await self._state.is_cancel_requested(task.task_id):
                        revoke_checkpoint(); return await self._finish(TaskResult(task.task_id,TaskStatus.FAILED,error="Cancellation became pending before success; external side effects require human review.",started_at=started))
                    if self._soc_triage is not None and "findings" in output:
                        validator=getattr(self._authorizer,"validate_auth_context",None)
                        if auth_context is None or not callable(validator) or not validator(auth_context, task.requested_by):
                            revoke_checkpoint()
                            return await self._finish(TaskResult(
                                task.task_id,TaskStatus.FAILED,
                                error="SOC ingestion requires a valid authenticated principal context; agent output was not accepted.",
                                started_at=started,
                            ))
                        summary=self._soc_triage.ingest(
                            task_id=task.task_id,
                            principal_id=auth_context.principal.principal_id,
                            agent_id=manifest.agent_id,
                            output={"findings": output["findings"]},
                        )
                        self._events.publish(Event("soc.ingestion.completed",task.task_id,{
                            "agent_id":manifest.agent_id,
                            "cases_created":summary.cases_created,
                            "findings_created":summary.findings_created,
                            "duplicates_suppressed":summary.duplicates_suppressed,
                        }))
                    revoke_checkpoint(); return await self._finish(TaskResult(task.task_id,TaskStatus.SUCCEEDED,output=output,started_at=started))
                except TaskCancellationRequested:
                    revoke_checkpoint(); return await self._finish(TaskResult(task.task_id,TaskStatus.CANCELLED,error="Agent acknowledged cooperative cancellation.",started_at=started))
                except CancellationPendingError:
                    revoke_checkpoint(); return await self._finish(TaskResult(task.task_id,TaskStatus.FAILED,error="Cancellation was requested but the agent did not acknowledge it; external side effects require human review.",started_at=started))
                except asyncio.CancelledError:
                    revoke_checkpoint(); await self._finish(TaskResult(task.task_id,TaskStatus.CANCELLED,error="Orchestrator coroutine cancelled; external side effects may require review.",started_at=started)); raise
                except Exception as exc:
                    revoke_checkpoint()
                    if attempt==attempt_limit:
                        error="Agent execution timed out." if isinstance(exc,asyncio.TimeoutError) else f"{type(exc).__name__}: agent execution failed"
                        return await self._finish(TaskResult(task.task_id,TaskStatus.FAILED,error=error,started_at=started))
        raise RuntimeError("unreachable orchestration state")
