"""Deterministic task planning and fail-closed delegation hand-offs.

Plans are data only. They do not authorize execution and never invoke agents.
A hand-off is a short-lived, single-use capability scoped to one task, plan
step, principal and destination agent. The orchestrator/security kernel must
still authorize the resulting TaskRequest immediately before execution.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
import json
import secrets
from typing import Callable, Iterable, Mapping


def _utc(value: datetime | None = None) -> datetime:
    value = value or datetime.now(timezone.utc)
    if value.tzinfo is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(timezone.utc)


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


@dataclass(frozen=True, slots=True)
class PlanStep:
    step_id: str
    task_type: str
    target: str
    agent_id: str
    parameters: Mapping[str, object] = field(default_factory=dict)
    depends_on: tuple[str, ...] = ()
    handoff_required: bool = True

    def __post_init__(self) -> None:
        for name in ("step_id", "task_type", "target", "agent_id"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name).strip():
                raise ValueError(f"{name} must be a non-empty string")
        if len(set(self.depends_on)) != len(self.depends_on):
            raise ValueError("depends_on must not contain duplicates")
        if self.step_id in self.depends_on:
            raise ValueError("a step cannot depend on itself")
        if not isinstance(self.handoff_required, bool):
            raise TypeError("handoff_required must be boolean")
        object.__setattr__(self, "parameters", dict(self.parameters))


@dataclass(frozen=True, slots=True)
class TaskPlan:
    task_id: str
    principal_id: str
    steps: tuple[PlanStep, ...]
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    plan_id: str = field(default_factory=lambda: secrets.token_hex(16))

    def __post_init__(self) -> None:
        if not self.task_id.strip() or not self.principal_id.strip():
            raise ValueError("task_id and principal_id are required")
        if not self.steps:
            raise ValueError("plan must contain at least one step")
        ids = [step.step_id for step in self.steps]
        if len(ids) != len(set(ids)):
            raise ValueError("plan step IDs must be unique")
        object.__setattr__(self, "created_at", _utc(self.created_at))
        _validate_dag(self.steps)

    @property
    def digest(self) -> str:
        payload = {
            "task_id": self.task_id,
            "principal_id": self.principal_id,
            "steps": [
                {
                    "step_id": s.step_id,
                    "task_type": s.task_type,
                    "target": s.target,
                    "agent_id": s.agent_id,
                    "parameters": dict(s.parameters),
                    "depends_on": list(s.depends_on),
                    "handoff_required": s.handoff_required,
                }
                for s in self.steps
            ],
        }
        return sha256(_canonical(payload).encode()).hexdigest()

    def ready_steps(self, completed: Iterable[str], running: Iterable[str] = ()) -> tuple[PlanStep, ...]:
        completed_set = set(completed)
        running_set = set(running)
        return tuple(
            step for step in self.steps
            if step.step_id not in completed_set | running_set
            and set(step.depends_on) <= completed_set
        )


@dataclass(frozen=True, slots=True)
class DelegationHandoff:
    token: str
    task_id: str
    plan_id: str
    plan_digest: str
    step_id: str
    principal_id: str
    source_agent_id: str
    destination_agent_id: str
    expires_at: datetime
    single_use: bool = True


@dataclass(frozen=True, slots=True)
class HandoffReceipt:
    token_digest: str
    task_id: str
    step_id: str
    source_agent_id: str
    destination_agent_id: str
    consumed_at: datetime


class PlanValidationError(ValueError):
    pass


def _validate_dag(steps: tuple[PlanStep, ...]) -> None:
    ids = {step.step_id for step in steps}
    for step in steps:
        unknown = set(step.depends_on) - ids
        if unknown:
            raise PlanValidationError(f"step {step.step_id} depends on unknown steps: {sorted(unknown)}")
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(step_id: str) -> None:
        if step_id in visiting:
            raise PlanValidationError("plan dependency graph contains a cycle")
        if step_id in visited:
            return
        visiting.add(step_id)
        step = next(s for s in steps if s.step_id == step_id)
        for dependency in step.depends_on:
            visit(dependency)
        visiting.remove(step_id)
        visited.add(step_id)

    for step in ids:
        visit(step)


class DelegationAuthority:
    """Issues and consumes scoped, single-use hand-offs.

    The optional validator is called at consumption time. It should be the
    Security Kernel's authorization/revalidation path; absence means deny.
    """

    def __init__(
        self,
        *,
        validator: Callable[[DelegationHandoff], bool] | None = None,
        ttl_seconds: float = 60.0,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._validator = validator
        self._ttl = ttl_seconds
        self._issued: dict[str, DelegationHandoff] = {}
        self._consumed: set[str] = set()
        self._secret = secrets.token_bytes(32)

    def issue(
        self,
        plan: TaskPlan,
        step: PlanStep,
        *,
        source_agent_id: str,
        now: datetime | None = None,
    ) -> DelegationHandoff:
        if not source_agent_id.strip():
            raise ValueError("source_agent_id must be non-empty")
        if step.agent_id == source_agent_id:
            raise PlanValidationError("delegation requires a different destination agent")
        if step.step_id not in {s.step_id for s in plan.steps}:
            raise PlanValidationError("step does not belong to plan")
        issued = _utc(now)
        token = secrets.token_urlsafe(32)
        handoff = DelegationHandoff(
            token=token,
            task_id=plan.task_id,
            plan_id=plan.plan_id,
            plan_digest=plan.digest,
            step_id=step.step_id,
            principal_id=plan.principal_id,
            source_agent_id=source_agent_id,
            destination_agent_id=step.agent_id,
            expires_at=issued + timedelta(seconds=self._ttl),
        )
        self._issued[token] = handoff
        return handoff

    def consume(
        self,
        handoff: DelegationHandoff,
        *,
        plan: TaskPlan,
        destination_agent_id: str,
        now: datetime | None = None,
    ) -> HandoffReceipt:
        current = _utc(now)
        stored = self._issued.get(handoff.token)
        if stored is None or stored != handoff or handoff.token in self._consumed:
            raise PermissionError("handoff is unknown, altered, or already consumed")
        if current >= handoff.expires_at:
            raise PermissionError("handoff expired")
        if handoff.plan_id != plan.plan_id or not hmac.compare_digest(handoff.plan_digest, plan.digest):
            raise PermissionError("handoff plan binding is invalid")
        if handoff.task_id != plan.task_id or handoff.principal_id != plan.principal_id:
            raise PermissionError("handoff task/principal binding is invalid")
        if handoff.destination_agent_id != destination_agent_id:
            raise PermissionError("handoff destination does not match")
        if self._validator is None or not self._validator(handoff):
            raise PermissionError("handoff authorization could not be revalidated")
        self._consumed.add(handoff.token)
        return HandoffReceipt(
            token_digest=sha256(handoff.token.encode()).hexdigest(),
            task_id=handoff.task_id,
            step_id=handoff.step_id,
            source_agent_id=handoff.source_agent_id,
            destination_agent_id=destination_agent_id,
            consumed_at=current,
        )


class TaskPlanner:
    """Builds and validates bounded plans without executing them."""

    def __init__(self, *, max_steps: int = 32, max_dependencies_per_step: int = 8) -> None:
        if max_steps < 1 or max_dependencies_per_step < 0:
            raise ValueError("plan bounds are invalid")
        self._max_steps = max_steps
        self._max_dependencies = max_dependencies_per_step

    def validate(self, plan: TaskPlan) -> None:
        if len(plan.steps) > self._max_steps:
            raise PlanValidationError("plan exceeds maximum step count")
        for step in plan.steps:
            if len(step.depends_on) > self._max_dependencies:
                raise PlanValidationError(f"step {step.step_id} exceeds dependency limit")
        _validate_dag(plan.steps)

    def create(
        self,
        task_id: str,
        principal_id: str,
        steps: Iterable[PlanStep],
        *,
        plan_id: str | None = None,
    ) -> TaskPlan:
        plan = TaskPlan(
            task_id=task_id,
            principal_id=principal_id,
            steps=tuple(steps),
            plan_id=plan_id or secrets.token_hex(16),
        )
        self.validate(plan)
        return plan
