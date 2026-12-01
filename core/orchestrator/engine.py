"""Bounded async task orchestrator with mandatory Security Kernel authorization."""
from __future__ import annotations

import inspect
import asyncio
import math
import hashlib
import json
from dataclasses import dataclass
from typing import Awaitable, Callable
from datetime import datetime, timezone
from core.agent_runtime.base import Agent, AgentExecutionContext, TaskCancellationRequested, TaskExecutionPending
from core.contracts import AgentManifest, TaskRequest, TaskResult, TaskStatus
from core.event_bus.bus import Event, EventBus
from core.identity.models import AuthContext
from core.policy_engine.decision import Authorizer
from core.policy_engine.approval import ApprovalGate
from core.state.store import CancellationPendingError, StateStore
from core.memory.context import OperationalMemoryContextBuilder
from core.memory.store import SQLiteOperationalMemoryStore
from core.agent_runtime.lifecycle import AgentLifecycle, AgentLifecycleManager, AgentResourceBudget, AgentResourceSnapshot
from security.soc.triage import SOCTriageEngine
from core.orchestrator.planning import DelegationAuthority, PlanStep, TaskPlan, TaskPlanner

@dataclass(frozen=True, slots=True)
class RecoverySummary:
    """Fail-closed recovery result; interrupted tasks are never replayed automatically."""
    interrupted_tasks: int
    replayed_tasks: int = 0
    manual_review_required: bool = True


@dataclass(frozen=True, slots=True)
class _AgentRegistration:
    agent: Agent
    manifest: AgentManifest

class Orchestrator:
    def __init__(self, *, authorizer: Authorizer, state: StateStore, events: EventBus, lifecycle: AgentLifecycleManager | None = None, agent_resource_budget: AgentResourceBudget | None = None, max_concurrency: int = 4, timeout_seconds: float = 60.0, max_attempts: int = 1, trusted_retry_agent_ids: frozenset[str] = frozenset(), retry_backoff_seconds: float = 0.25, retry_backoff_multiplier: float = 2.0, max_retry_backoff_seconds: float = 5.0, retry_sleeper: Callable[[float], Awaitable[None]] | None = None, memory_store: SQLiteOperationalMemoryStore | None = None, soc_triage: SOCTriageEngine | None = None) -> None:
        if max_concurrency < 1 or timeout_seconds <= 0 or max_attempts < 1: raise ValueError("concurrency, timeout and attempts must be positive")
        for name, value in (("retry_backoff_seconds", retry_backoff_seconds), ("retry_backoff_multiplier", retry_backoff_multiplier), ("max_retry_backoff_seconds", max_retry_backoff_seconds)):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
                raise ValueError(f"{name} must be a finite non-negative number")
        if retry_backoff_multiplier < 1:
            raise ValueError("retry_backoff_multiplier must be at least 1")
        if max_retry_backoff_seconds < retry_backoff_seconds:
            raise ValueError("max_retry_backoff_seconds must be >= retry_backoff_seconds")
        if any(not isinstance(agent_id, str) or not agent_id.strip() for agent_id in trusted_retry_agent_ids): raise ValueError("trusted retry agent IDs must be non-empty strings")
        self._authorizer,self._state,self._events=authorizer,state,events
        self._semaphore=asyncio.Semaphore(max_concurrency); self._timeout,self._max_attempts=timeout_seconds,max_attempts
        self._retry_backoff_seconds=retry_backoff_seconds; self._retry_backoff_multiplier=retry_backoff_multiplier; self._max_retry_backoff_seconds=max_retry_backoff_seconds
        self._retry_sleeper=retry_sleeper or asyncio.sleep; self._active_tasks:dict[str,asyncio.Task[TaskResult]]={}
        self._trusted_retry_agent_ids=frozenset(trusted_retry_agent_ids); self._agents:dict[str,_AgentRegistration]={}
        self._memory_builder=OperationalMemoryContextBuilder(memory_store) if memory_store is not None else None
        if soc_triage is not None and not isinstance(soc_triage, SOCTriageEngine): raise TypeError("soc_triage must be an SOCTriageEngine")
        self._soc_triage=soc_triage
        self._lifecycle=lifecycle or AgentLifecycleManager()
        self._agent_resource_budget=agent_resource_budget or AgentResourceBudget(max_concurrent=max_concurrency)

    def unregister(self, agent_id: str) -> bool:
        """Remove an agent from the trusted registry; future dispatches fail closed."""
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise ValueError("agent_id must be a non-empty string")
        removed=self._agents.pop(agent_id, None) is not None
        if removed:
            self._lifecycle.revoke(agent_id)
            revoke_agent=getattr(self._authorizer,"revoke_agent",None)
            if callable(revoke_agent): revoke_agent(agent_id)
        return removed

    async def cancel_task(self, task_id: str, *, force: bool = False) -> bool:
        """Request cancellation; force=True also cancels the orchestrator task.

        Forced cancellation is safe for the built-in process runner because it
        shields process-group/cgroup cleanup before propagating CancelledError.
        """
        accepted=await self._state.request_cancel(task_id)
        if accepted:
            active=self._active_tasks.get(task_id)
            mode="forced" if force else "cooperative"
            self._events.publish(Event("task.cancel_requested",task_id,{"task_id":task_id,"mode":mode}))
            if force and active is not None and not active.done():
                active.cancel()
        return accepted

    async def recover_interrupted_tasks(self) -> RecoverySummary:
        """Recover unfinished durable tasks without replaying side effects."""
        recover=getattr(self._state,"recover_interrupted_tasks",None)
        if not callable(recover):
            raise RuntimeError("configured state store does not support durable recovery")
        count=await recover()
        self._events.publish(Event("task.recovery.completed","runtime",{
            "interrupted_tasks":count,"replayed_tasks":0,"manual_review_required":True,
        }))
        return RecoverySummary(interrupted_tasks=count)

    def agent_resource_snapshot(self, agent_id: str) -> AgentResourceSnapshot:
        return self._lifecycle.snapshot(agent_id)

    def register(self, agent: Agent) -> None:
        manifest=agent.manifest
        if manifest.agent_id in self._agents: raise ValueError(f"duplicate agent id: {manifest.agent_id}")
        self._agents[manifest.agent_id]=_AgentRegistration(agent=agent, manifest=manifest)
        self._lifecycle.register(manifest.agent_id, self._agent_resource_budget)
        self._lifecycle.transition(manifest.agent_id, AgentLifecycle.STARTING)
        self._lifecycle.transition(manifest.agent_id, AgentLifecycle.RUNNING)
        register_agent=getattr(self._authorizer,"register_agent",None)
        if callable(register_agent): register_agent(manifest)

    async def _persist_final(self, result: TaskResult) -> TaskResult:
        """Persist final task result, honoring cancellation-race rules."""
        try:
            await self._state.save(result)
        except CancellationPendingError:
            # Preserve state consistency: if cancellation was requested, do not mark succeeded.
            if result.status is TaskStatus.SUCCEEDED:
                failed = TaskResult(result.task_id, TaskStatus.FAILED, error="Cancellation became pending before success; external side effects require human review.", started_at=result.started_at, finished_at=result.finished_at, output=result.output)
                await self._state.save(failed)
                self._events.publish(Event("task.failed", result.task_id, {"reason": "cancellation_pending"}))
                return failed
            raise
        if result.status is TaskStatus.SUCCEEDED:
            self._events.publish(Event("task.completed", result.task_id, {"status": "succeeded"}))
        elif result.status is TaskStatus.CANCELLED:
            self._events.publish(Event("task.cancelled", result.task_id, {}))
        elif result.status is TaskStatus.FAILED:
            self._events.publish(Event("task.failed", result.task_id, {"reason": result.error or "failed"}))
        return result

    async def execute_plan(self, plan: TaskPlan, *, auth_context: AuthContext | None, handoff_authority: DelegationAuthority | None = None, task_factory: Callable[[PlanStep], TaskRequest] | None = None, max_step_attempts: int = 1) -> list[TaskResult]:
        self_planner=TaskPlanner()
        self_planner.validate(plan)
        if not isinstance(max_step_attempts,int) or max_step_attempts<1: raise ValueError("max_step_attempts must be >=1")
        authority=handoff_authority or DelegationAuthority(validator=lambda h: h.plan_id==plan.plan_id and h.principal_id==plan.principal_id)
        completed:set[str]=set(); results:list[TaskResult]=[]; receipts=[]
        while len(completed) < len(plan.steps):
            ready=plan.ready_steps(completed)
            if not ready:
                raise RuntimeError("plan is not executable: no ready steps")
            for step in ready:
                if step.handoff_required and step.depends_on:
                    source=next(s.agent_id for s in plan.steps if s.step_id==step.depends_on[0])
                    if source != step.agent_id:
                        handoff=authority.issue(plan, step, source_agent_id=source)
                        receipt=authority.consume(handoff, plan=plan, destination_agent_id=step.agent_id)
                        receipts.append({"step_id":step.step_id,"token_digest":receipt.token_digest,"source":receipt.source_agent_id,"destination":receipt.destination_agent_id})
                        self._events.publish(Event("plan.handoff.consumed",plan.task_id,{"plan_id":plan.plan_id,"step_id":step.step_id,"token_digest":receipt.token_digest}))
            async def _run_step(step):
                last=None
                for attempt in range(1,max_step_attempts+1):
                    if task_factory is not None:
                        base = await task_factory(step) if inspect.iscoroutinefunction(task_factory) else task_factory(step)
                    else:
                        base = TaskRequest(step.task_type, step.target, plan.principal_id, dict(step.parameters))
                    params = {**dict(base.parameters), "plan_id": plan.plan_id, "plan_digest": plan.digest, "step_id": step.step_id}
                    req = TaskRequest(base.task_type, base.target, base.requested_by, params, task_id=base.task_id)
                    last = await self.submit(req, auth_context=auth_context)
                    if last.status is TaskStatus.SUCCEEDED:
                        return step.step_id,last,attempt
                    if attempt < max_step_attempts:
                        await self._retry_sleeper(min(self._max_retry_backoff_seconds, self._retry_backoff_seconds * (self._retry_backoff_multiplier ** (attempt-1))))
                return step.step_id,last, max_step_attempts
            batch=await asyncio.gather(*[_run_step(step) for step in ready])
            for step_id,res,attempts in batch:
                results.append(res)
                self._events.publish(Event("plan.step.completed",plan.task_id,{"plan_id":plan.plan_id,"step_id":step_id,"status":res.status.value,"attempts":attempts}))
                if res.status is TaskStatus.SUCCEEDED:
                    completed.add(step_id)
            if any(r.status is not TaskStatus.SUCCEEDED for _,r,_ in batch):
                return results
        self._events.publish(Event("plan.completed",plan.task_id,{"plan_id":plan.plan_id,"steps":len(plan.steps),"handoffs":len(receipts)}))
        return results

    async def submit(self, task: TaskRequest, *, auth_context: AuthContext | None = None,
                     approval_id: str | None = None) -> TaskResult:
        started=datetime.now(timezone.utc)
        resume_checkpoint = None
        if task.resume_from_task_id is not None:
            if approval_id is not None:
                raise ValueError("approval_id argument cannot be combined with typed resume approval fields")
            if task.resume_from_task_id == task.task_id:
                raise ValueError("resume task must use a new task ID")
            original = await self._state.get(task.resume_from_task_id)
            if original is None or original.status is not TaskStatus.FAILED:
                raise PermissionError("checkpoint resume requires an existing failed task")
            list_checkpoints = getattr(self._state, "list_checkpoints", None)
            verify_checkpoint = getattr(self._state, "verify_checkpoint", None)
            approval_store = getattr(self._state, "approval_store", None)
            if not callable(list_checkpoints) or not callable(verify_checkpoint) or not callable(approval_store):
                raise PermissionError("configured state store does not support safe checkpoint resume")
            checkpoints = await list_checkpoints(task.resume_from_task_id)
            resume_checkpoint = next(
                (checkpoint for checkpoint in checkpoints if checkpoint.checkpoint_id == task.resume_checkpoint_id),
                None,
            )
            if resume_checkpoint is None or not await verify_checkpoint(resume_checkpoint):
                raise PermissionError("checkpoint is missing, out of scope, or integrity verification failed")
            if auth_context is None or auth_context.principal.principal_id != task.requested_by:
                raise PermissionError("checkpoint resume requires an authenticated principal matching the task")
            binding = hashlib.sha256(json.dumps({
                "task_id": task.resume_from_task_id,
                "task_type": task.task_type,
                "target": task.target,
                "parameters": task.parameters,
                "checkpoint_id": resume_checkpoint.checkpoint_id,
                "checkpoint_digest": resume_checkpoint.digest,
            }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
            self._events.publish(Event("task.checkpoint_resume.approved", task.task_id, {
                "original_task_id": task.resume_from_task_id,
                "checkpoint_id": resume_checkpoint.checkpoint_id,
                "approval_consumed": False,
            }))
        create_task = getattr(self._state, "create_task", None)
        if auth_context is not None and callable(create_task):
            principal_id = auth_context.principal.principal_id
            if principal_id != task.requested_by:
                raise PermissionError("authenticated principal must match task.requested_by")
            created = await create_task(task, principal_id=principal_id)
        else:
            created = await self._state.create_if_absent(TaskResult(task.task_id,TaskStatus.PENDING,started_at=started))
        if not created: raise ValueError("task_id already exists")
        if task.resume_from_task_id is not None:
            binding = hashlib.sha256(json.dumps({
                "task_id": task.resume_from_task_id,
                "task_type": task.task_type,
                "target": task.target,
                "parameters": task.parameters,
                "checkpoint_id": resume_checkpoint.checkpoint_id,
                "checkpoint_digest": resume_checkpoint.digest,
            }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
            gate = ApprovalGate(self._state.approval_store())
            try:
                gate.consume(
                    task.resume_approval_id,
                    task_id=task.resume_from_task_id,
                    principal_id=task.requested_by,
                    action="task.resume",
                    resource=f"checkpoint-resume:{binding}",
                    approver_id=task.resume_approver_id,
                )
            except Exception as exc:
                return await self._persist_final(TaskResult(task.task_id,TaskStatus.FAILED,error=f"Checkpoint resume approval consume failed: {exc}",started_at=started))
        current=asyncio.current_task()
        if current is not None:
            self._active_tasks[task.task_id]=current
            current.add_done_callback(lambda _: self._active_tasks.pop(task.task_id,None))
        if task.task_type in {"vulnerability.assessment.scan", "vulnerability.assessment.persist"}:
            validator = getattr(self._authorizer, "validate_auth_context", None)
            if (auth_context is None or not callable(validator)
                    or not validator(auth_context, task.requested_by)):
                return await self._persist_final(TaskResult(
                    task.task_id, TaskStatus.FAILED,
                    error="Vulnerability assessment requires a live authenticated context matching the task principal.",
                    started_at=started,
                ))
        if self._soc_triage is not None:
            validator=getattr(self._authorizer,"validate_auth_context",None)
            if auth_context is None or not callable(validator) or not validator(auth_context, task.requested_by):
                return await self._persist_final(TaskResult(
                    task.task_id,TaskStatus.FAILED,
                    error="SOC-enabled orchestration requires a valid authenticated context matching the requested principal.",
                    started_at=started,
                ))
        registration=next((item for item in self._agents.values() if task.task_type in item.manifest.supported_task_types),None)
        if registration is None: return await self._persist_final(TaskResult(task.task_id,TaskStatus.FAILED,error="No registered agent supports this task type.",started_at=started))
        agent=registration.agent
        manifest=registration.manifest
        if agent.manifest != manifest:
            return await self._persist_final(TaskResult(task.task_id,TaskStatus.FAILED,error="Registered agent identity/manifest changed after registration; task denied.",started_at=started))
        try:
            decision=await self._authorizer.authorize(
                task,
                manifest.agent_id,
                auth_context=auth_context,
                approval_id=approval_id,
                agent_manifest=manifest,
            )
        except Exception:
            return await self._persist_final(TaskResult(
                task.task_id,
                TaskStatus.FAILED,
                error="Authorization could not be verified; task denied.",
                started_at=started,
            ))
        if not decision.allowed: return await self._persist_final(TaskResult(task.task_id,TaskStatus.FAILED,error=decision.reason,started_at=started))
        async with self._semaphore:
            await self._state.save(TaskResult(task.task_id,TaskStatus.RUNNING,started_at=started)); self._events.publish(Event("task.started",task.task_id,{"task_type":task.task_type}))
            if await self._state.is_cancel_requested(task.task_id): return await self._persist_final(TaskResult(task.task_id,TaskStatus.CANCELLED,error="Task cancelled before agent execution.",started_at=started))
            retry_is_trusted=manifest.retry_safe and manifest.agent_id in self._trusted_retry_agent_ids; attempt_limit=self._max_attempts if retry_is_trusted else 1
            for attempt in range(1,attempt_limit+1):
                if attempt > 1:
                    delay=min(self._max_retry_backoff_seconds, self._retry_backoff_seconds * (self._retry_backoff_multiplier ** (attempt - 2)))
                    try:
                        if await self._state.is_cancel_requested(task.task_id):
                            return await self._persist_final(TaskResult(task.task_id,TaskStatus.CANCELLED,error="Task cancelled during retry backoff.",started_at=started))
                        if delay:
                            self._events.publish(Event("task.retry_backoff",task.task_id,{"attempt":attempt,"delay_seconds":delay}))
                            await self._retry_sleeper(delay)
                    except asyncio.CancelledError:
                        await self._persist_final(TaskResult(task.task_id,TaskStatus.CANCELLED,error="Task forcibly cancelled during retry backoff.",started_at=started))
                        raise
                try:
                    revalidate=getattr(self._authorizer,"revalidate",None)
                    if not callable(revalidate):
                        revalidate=self._authorizer.authorize
                    dispatch_check=await revalidate(
                        task, manifest.agent_id, agent_manifest=manifest,
                        auth_context=auth_context,
                    )
                except Exception:
                    return await self._persist_final(TaskResult(task.task_id,TaskStatus.FAILED,error="Dispatch authorization could not be verified; task denied.",started_at=started))
                if not dispatch_check.allowed:
                    return await self._persist_final(TaskResult(task.task_id,TaskStatus.FAILED,error=dispatch_check.reason,started_at=started))
                current_registration=self._agents.get(manifest.agent_id)
                if current_registration is not registration:
                    return await self._persist_final(TaskResult(task.task_id,TaskStatus.FAILED,error="Agent was revoked or replaced before dispatch; task denied.",started_at=started))
                if agent.manifest != manifest:
                    return await self._persist_final(TaskResult(task.task_id,TaskStatus.FAILED,error="Registered agent identity/manifest changed before dispatch; task denied.",started_at=started))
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
                    # Never mix a principal's unrelated cases into a task context.
                    # A case must be explicitly selected by the authenticated task;
                    # absent case scope means no historical memory is injected.
                    case_id = task.parameters.get("case_id")
                    if case_id is not None and (
                        not isinstance(case_id, str) or not case_id.strip()
                    ):
                        revoke_checkpoint()
                        return await self._persist_final(TaskResult(
                            task.task_id, TaskStatus.FAILED,
                            error="Operational memory case scope is invalid; task denied.",
                            started_at=started,
                        ))
                    try:
                        if case_id is not None:
                            memory_context=await self._memory_builder.build(
                                query=f"{task.task_type} {task.target}"[:512],
                                principal_id=auth_context.principal.principal_id,
                                case_id=case_id,
                                exclude_task_id=task.task_id,
                            )
                    except Exception:
                        revoke_checkpoint()
                        return await self._persist_final(TaskResult(
                            task.task_id,TaskStatus.FAILED,
                            error="Operational memory retrieval could not be verified; task denied.",
                            started_at=started,
                        ))
                context=AgentExecutionContext(
                    task.task_id,
                    write_checkpoint,
                    check_cancellation,
                    memory_context,
                    resume_checkpoint,
                    auth_context,
                )
                try:
                    resource_started=self._lifecycle.begin_execution(manifest.agent_id)
                except Exception:
                    revoke_checkpoint()
                    return await self._persist_final(TaskResult(
                        task.task_id,TaskStatus.FAILED,
                        error="Agent execution budget or lifecycle state denied dispatch; task failed.",
                        started_at=started,
                    ))
                try:
                    contextual=getattr(agent,"execute_with_context",None); operation=contextual(task,context) if callable(contextual) else agent.execute(task)
                    output=await asyncio.wait_for(operation,timeout=self._timeout)
                    # Revocation may race with a long-running agent operation.
                    # Re-check identity, trust, capability and registration before
                    # accepting its output. This cannot undo external side effects
                    # already performed by an in-flight handler.
                    post_dispatch_check = getattr(self._authorizer, "revalidate", None)
                    if not callable(post_dispatch_check):
                        self._lifecycle.finish_execution(manifest.agent_id, resource_started, failed=True)
                        revoke_checkpoint()
                        return await self._persist_final(TaskResult(
                            task.task_id, TaskStatus.FAILED,
                            error="Post-execution authorization revalidation is unavailable; output rejected.",
                            started_at=started,
                        ))
                    try:
                        post_check = await post_dispatch_check(
                            task, manifest.agent_id,
                            agent_manifest=manifest,
                            auth_context=auth_context,
                        )
                    except Exception:
                        post_check = None
                    if (
                        post_check is None
                        or not post_check.allowed
                        or self._agents.get(manifest.agent_id) is not registration
                        or agent.manifest != manifest
                    ):
                        self._lifecycle.finish_execution(manifest.agent_id, resource_started, failed=True)
                        revoke_checkpoint()
                        reason = (
                            post_check.reason if post_check is not None
                            else "post-execution authorization could not be verified"
                        )
                        return await self._persist_final(TaskResult(
                            task.task_id, TaskStatus.FAILED,
                            error=f"Agent identity or capability was revoked during execution; output rejected: {reason}",
                            started_at=started,
                        ))
                    if not isinstance(output,dict):
                        self._lifecycle.finish_execution(manifest.agent_id, resource_started, failed=True)
                        revoke_checkpoint()
                        return await self._persist_final(TaskResult(task.task_id,TaskStatus.FAILED,error="Agent output must be a dictionary.",started_at=started))
                    # An agent returning a structured non-success outcome is not a
                    # successful task. Preserve its diagnostic output but never let
                    # unavailable, partial, planned or blocked work become SUCCEEDED.
                    agent_status = output.get("status")
                    if agent_status in {"blocked", "unavailable", "partial", "planned", "error"}:
                        self._lifecycle.finish_execution(manifest.agent_id, resource_started, failed=True)
                        revoke_checkpoint()
                        return await self._persist_final(TaskResult(
                            task.task_id, TaskStatus.FAILED,
                            error=f"Agent did not complete successfully (status={agent_status}).",
                            output=output, started_at=started,
                        ))
                    if await self._state.is_cancel_requested(task.task_id):
                        self._lifecycle.finish_execution(manifest.agent_id, resource_started, failed=False)
                        revoke_checkpoint(); return await self._persist_final(TaskResult(task.task_id,TaskStatus.FAILED,error="Cancellation became pending before success; external side effects require human review.",started_at=started))
                    if self._soc_triage is not None and "findings" in output:
                        validator=getattr(self._authorizer,"validate_auth_context",None)
                        if auth_context is None or not callable(validator) or not validator(auth_context, task.requested_by):
                            self._lifecycle.finish_execution(manifest.agent_id, resource_started, failed=True)
                            revoke_checkpoint()
                            return await self._persist_final(TaskResult(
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
                    self._lifecycle.finish_execution(manifest.agent_id, resource_started, failed=False)
                    revoke_checkpoint(); return await self._persist_final(TaskResult(task.task_id,TaskStatus.SUCCEEDED,output=output,started_at=started))
                except TaskExecutionPending as exc:
                    self._lifecycle.finish_execution(manifest.agent_id, resource_started, failed=False)
                    revoke_checkpoint()
                    self._events.publish(Event("task.pending", task.task_id, {
                        "agent_id": manifest.agent_id,
                        "provider": exc.output.get("provider"),
                        "job_id": exc.output.get("job_id"),
                    }))
                    return await self._persist_final(TaskResult(
                        task.task_id, TaskStatus.PENDING,
                        output=exc.output, started_at=started,
                    ))
                except TaskCancellationRequested:
                    self._lifecycle.finish_execution(manifest.agent_id, resource_started, failed=False)
                    revoke_checkpoint(); return await self._persist_final(TaskResult(task.task_id,TaskStatus.CANCELLED,error="Agent acknowledged cooperative cancellation.",started_at=started))
                except CancellationPendingError:
                    self._lifecycle.finish_execution(manifest.agent_id, resource_started, failed=False)
                    revoke_checkpoint(); return await self._persist_final(TaskResult(task.task_id,TaskStatus.FAILED,error="Cancellation was requested but the agent did not acknowledge it; external side effects require human review.",started_at=started))
                except asyncio.CancelledError:
                    self._lifecycle.finish_execution(manifest.agent_id, resource_started, failed=False)
                    revoke_checkpoint(); await self._persist_final(TaskResult(task.task_id,TaskStatus.CANCELLED,error="Orchestrator coroutine cancelled; external side effects may require review.",started_at=started)); raise
                except Exception as exc:
                    self._lifecycle.finish_execution(manifest.agent_id, resource_started, failed=True)
                    revoke_checkpoint()
                    if attempt==attempt_limit:
                        error="Agent execution timed out." if isinstance(exc,asyncio.TimeoutError) else f"{type(exc).__name__}: agent execution failed"
                        self._events.publish(Event("task.failed",task.task_id,{"attempts":attempt,"recovery":"manual_review_required"}))
                        return await self._persist_final(TaskResult(task.task_id,TaskStatus.FAILED,error=error,started_at=started))
        raise RuntimeError("unreachable orchestration state")
