"""Paid Cyber Core plan catalog.

There is deliberately no Free plan. These limits are the documented initial
product defaults; the Platform entitlement snapshot remains authoritative and
may override them without a Core release. Values here are not a promise of
commercial approval.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Mapping

GIB = 1024 * 1024 * 1024

PAID_PLAN_IDS = (
    "starter",
    "professional",
    "advanced",
    "business",
    "business_plus",
    "enterprise",
)

# Explicitly rejected identifiers. A free AXYRON ATOMIC account may exist, but
# it can never execute Cyber Core.
FREE_PLAN_IDS = frozenset({"", "free", "trial", "none", "community"})

_LIMIT_RANGES = {
    "concurrent_jobs": (1, 1000),
    "executions_per_month": (1, 100_000_000),
    "enabled_agents": (1, 10_000),
    "artifact_storage_bytes": (1024 * 1024, 100 * 1024 * GIB),
    "audit_retention_days": (1, 3650),
}
_REQUIRED_LIMITS = tuple(_LIMIT_RANGES)


@dataclass(frozen=True, slots=True)
class Plan:
    plan_id: str
    name: str
    concurrent_jobs: int | None
    executions_per_month: int | None
    enabled_agents: int | None
    artifact_storage_bytes: int | None
    audit_retention_days: int | None
    tool_access: str
    contract_limits: bool = False

    def defaults(self) -> dict[str, int]:
        values = {
            "concurrent_jobs": self.concurrent_jobs,
            "executions_per_month": self.executions_per_month,
            "enabled_agents": self.enabled_agents,
            "artifact_storage_bytes": self.artifact_storage_bytes,
            "audit_retention_days": self.audit_retention_days,
        }
        return {key: value for key, value in values.items() if value is not None}


PLANS: dict[str, Plan] = {
    "starter": Plan("starter", "Starter", 1, 200, 5, 1 * GIB, 30, "read_only_proposals"),
    "professional": Plan("professional", "Professional", 2, 1_000, 15, 5 * GIB, 90, "controlled"),
    "advanced": Plan("advanced", "Advanced", 5, 5_000, 30, 20 * GIB, 180, "controlled"),
    "business": Plan("business", "Business", 10, 20_000, 50, 100 * GIB, 365, "controlled"),
    "business_plus": Plan("business_plus", "Business Plus", 20, 50_000, 80, 250 * GIB, 365, "controlled"),
    "enterprise": Plan("enterprise", "Enterprise", None, None, None, None, None, "contract", True),
}


class PlanError(ValueError):
    """The plan or its limits are not acceptable for Cyber Core execution."""


def require_paid_plan(plan_id: str) -> Plan:
    if not isinstance(plan_id, str):
        raise PlanError("plan_id must be a string")
    normalized = plan_id.strip().lower().replace("-", "_")
    if normalized in FREE_PLAN_IDS:
        raise PlanError("free-or-missing-plan-cannot-execute-cyber-core")
    plan = PLANS.get(normalized)
    if plan is None:
        raise PlanError("unknown-plan")
    return plan


def normalize_limits(plan: Plan, supplied: Mapping[str, Any] | None) -> dict[str, int]:
    """Merge Platform overrides with provisional defaults; reject unsafe values."""
    if supplied is None:
        supplied = {}
    if not isinstance(supplied, Mapping):
        raise PlanError("entitlement limits must be an object")
    unknown = sorted(set(supplied) - set(_LIMIT_RANGES))
    if unknown:
        raise PlanError(f"unknown entitlement limit: {unknown[0]}")
    defaults = plan.defaults()
    result: dict[str, int] = {}
    for name, (low, high) in _LIMIT_RANGES.items():
        if name in supplied:
            value = supplied[name]
        elif name in defaults:
            value = defaults[name]
        else:
            raise PlanError(f"contract plan requires an explicit {name} limit")
        if isinstance(value, bool) or not isinstance(value, int):
            raise PlanError(f"{name} must be an integer")
        if not low <= value <= high:
            raise PlanError(f"{name} is outside the permitted range")
        result[name] = value
    return result


def plan_allows_agent(plan: Plan, enabled_agents: int, agent_index: int) -> bool:
    if not isinstance(agent_index, int) or agent_index < 0:
        return False
    return agent_index < enabled_agents


def describe_plan(plan_id: str) -> dict[str, Any]:
    plan = require_paid_plan(plan_id)
    return {
        "plan_id": plan.plan_id,
        "name": plan.name,
        "provisional_defaults": plan.defaults(),
        "tool_access": plan.tool_access,
        "contract_limits": plan.contract_limits,
        "free_plan": False,
    }


def with_limits(plan: Plan, limits: Mapping[str, int]) -> Plan:
    return replace(
        plan,
        concurrent_jobs=limits["concurrent_jobs"],
        executions_per_month=limits["executions_per_month"],
        enabled_agents=limits["enabled_agents"],
        artifact_storage_bytes=limits["artifact_storage_bytes"],
        audit_retention_days=limits["audit_retention_days"],
    )
