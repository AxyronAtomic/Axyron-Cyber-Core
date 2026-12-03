"""Platform-issued capability grants and plan ceilings for local Core execution.

Platform grants remain mandatory. Plan rules are an additional ceiling and never
replace approval, risk, resource, license, or principal checks.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable
from threading import RLock


@dataclass(frozen=True, slots=True)
class PlatformCapabilityGrant:
    grant_id: str
    agent_id: str
    skill_id: str
    tool_id: str
    action: str
    resource: str
    risk_level: str
    approval_required: bool
    limits: dict[str, Any]
    expires_at: datetime

    def __post_init__(self) -> None:
        for name in ("grant_id", "agent_id", "skill_id", "tool_id", "action", "resource"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if self.risk_level not in {"read_only", "proposal", "controlled_write"}:
            raise ValueError("invalid capability risk level")
        if not isinstance(self.approval_required, bool):
            raise TypeError("approval_required must be boolean")
        if not isinstance(self.limits, dict):
            raise TypeError("limits must be a dict")
        if not isinstance(self.expires_at, datetime) or self.expires_at.tzinfo is None:
            raise ValueError("expires_at must be timezone-aware")

    def valid(self, now: datetime | None = None) -> bool:
        current = now or datetime.now(timezone.utc)
        return current < self.expires_at

    def allows(
        self,
        *,
        agent_id: str,
        skill_id: str,
        tool_id: str,
        action: str,
        resource: str,
        now: datetime | None = None,
    ) -> bool:
        if not self.valid(now):
            return False
        return (
            self.agent_id == agent_id
            and self.skill_id == skill_id
            and self.tool_id == tool_id
            and self.action == action
            and self._resource_matches(self.resource, resource)
        )

    @staticmethod
    def _resource_matches(granted: str, requested: str) -> bool:
        if granted == requested:
            return True
        if granted.endswith(":*") and granted.count("*") == 1 and granted.count(":") >= 2:
            prefix = granted[:-1]
            return len(requested) > len(prefix) and requested.startswith(prefix)
        return False


@dataclass(frozen=True, slots=True)
class PlatformPlanRule:
    subject_type: str
    subject_id: str
    access_level: str
    enabled: bool = True

    def __post_init__(self) -> None:
        if self.subject_type not in {"agent", "skill", "tool"}:
            raise ValueError("invalid plan policy subject type")
        if not isinstance(self.subject_id, str) or not self.subject_id.strip():
            raise ValueError("subject_id must be a non-empty string")
        if self.access_level not in {"none", "read", "execute", "controlled"}:
            raise ValueError("invalid plan policy access level")
        if not isinstance(self.enabled, bool):
            raise TypeError("enabled must be boolean")


class PlatformCapabilitySet:
    """Fail-closed in-memory snapshot of Platform grants."""

    def __init__(
        self,
        grants: tuple[PlatformCapabilityGrant, ...] = (),
        *,
        principal_id: str | None = None,
        principal_provider: Callable[[], str | None] | None = None,
        usage_reserver: Callable[..., Any] | None = None,
        usage_settler: Callable[..., Any] | None = None,
    ) -> None:
        if principal_id is not None and (
            not isinstance(principal_id, str) or not principal_id.strip()
        ):
            raise ValueError("principal_id must be a non-empty string when bound")
        if principal_provider is not None and not callable(principal_provider):
            raise TypeError("principal_provider must be callable")
        if usage_reserver is not None and not callable(usage_reserver):
            raise TypeError("usage_reserver must be callable or None")
        if usage_settler is not None and not callable(usage_settler):
            raise TypeError("usage_settler must be callable or None")
        self._principal_id = principal_id
        self._principal_provider = principal_provider
        self._usage_reserver = usage_reserver
        self._usage_settler = usage_settler
        self._grants = grants
        self._policy_rules: dict[tuple[str, str], PlatformPlanRule] = {}
        self._policy_loaded = False
        self._usage: dict[str, int] = {}
        self._lock = RLock()

    def set_usage_callbacks(
        self, reserver: Callable[..., Any], settler: Callable[..., Any]
    ) -> None:
        if not callable(reserver) or not callable(settler):
            raise TypeError("usage callbacks must be callable")
        with self._lock:
            self._usage_reserver = reserver
            self._usage_settler = settler

    def _assert_usage_principal(self, principal_id: str) -> None:
        if self._principal_id is None or principal_id != self._principal_id:
            raise PermissionError("platform-capability-principal-mismatch")
        if self._principal_provider is not None:
            try:
                if self._principal_provider() != self._principal_id:
                    raise PermissionError("platform-capability-principal-mismatch")
            except PermissionError:
                raise
            except Exception:
                raise PermissionError("platform-capability-principal-unavailable") from None

    async def reserve_execution(
        self, *, agent_id: str, skill_id: str, principal_id: str
    ) -> str:
        self._assert_usage_principal(principal_id)
        with self._lock:
            reserver = self._usage_reserver
        if reserver is None:
            raise PermissionError("platform-usage-accounting-unavailable")
        try:
            result = await reserver(agent_id=agent_id, skill_id=skill_id, principal_id=principal_id)
        except Exception:
            raise PermissionError("platform-usage-reservation-failed") from None
        reservation_id = result.get("reservationId") if isinstance(result, dict) else None
        if not isinstance(result, dict) or result.get("ok") is not True or not isinstance(reservation_id, str) or not reservation_id:
            raise PermissionError("platform-usage-reservation-denied")
        return reservation_id

    async def settle_execution(
        self, *, reservation_id: str, outcome: str, principal_id: str
    ) -> None:
        self._assert_usage_principal(principal_id)
        if outcome not in {"completed", "failed", "canceled"}:
            raise ValueError("invalid usage outcome")
        with self._lock:
            settler = self._usage_settler
        if settler is None:
            raise PermissionError("platform-usage-accounting-unavailable")
        try:
            result = await settler(reservation_id=reservation_id, outcome=outcome, principal_id=principal_id)
        except Exception:
            raise PermissionError("platform-usage-settlement-failed") from None
        if not isinstance(result, dict) or result.get("ok") is not True:
            raise PermissionError("platform-usage-settlement-rejected")

    def replace_policy(self, rules: tuple[PlatformPlanRule, ...]) -> None:
        if not isinstance(rules, tuple) or any(not isinstance(rule, PlatformPlanRule) for rule in rules):
            raise TypeError("rules must be a tuple of PlatformPlanRule")
        mapped = {(rule.subject_type, rule.subject_id): rule for rule in rules}
        if len(mapped) != len(rules):
            raise ValueError("duplicate plan policy rule")
        with self._lock:
            self._policy_rules = mapped
            self._policy_loaded = True

    def clear_policy(self) -> None:
        with self._lock:
            self._policy_rules = {}
            self._policy_loaded = False

    def require_subject(
        self, *, subject_type: str, subject_id: str, principal_id: str | None = None
    ) -> PlatformPlanRule:
        """Require an explicit plan allow before an agent or skill is dispatched."""
        if subject_type not in {"agent", "skill"} or not isinstance(subject_id, str) or not subject_id.strip():
            raise PermissionError("platform-plan-subject-invalid")
        if self._principal_id is None or principal_id != self._principal_id:
            raise PermissionError("platform-capability-principal-mismatch")
        if self._principal_provider is not None:
            try:
                if self._principal_provider() != self._principal_id:
                    raise PermissionError("platform-capability-principal-mismatch")
            except PermissionError:
                raise
            except Exception:
                raise PermissionError("platform-capability-principal-unavailable") from None
        with self._lock:
            if not self._policy_loaded:
                raise PermissionError("platform-plan-policy-not-loaded")
            rule = self._policy_rules.get((subject_type, subject_id))
        if not rule or not rule.enabled or rule.access_level not in {"execute", "controlled"}:
            raise PermissionError("platform-plan-subject-denied")
        return rule

    def _plan_allows(
        self, *, agent_id: str, skill_id: str, tool_id: str, risk_level: str
    ) -> bool:
        # Bind the Platform grant's risk to the authoritative local catalog.
        # A stale or administrator-misclassified grant must not downgrade a
        # mutating/active-external/unknown tool into read-only execution.
        try:
            from core.catalog.tool_policy import tool_risk
            catalog_risk = tool_risk(tool_id)
        except Exception:
            return False
        expected_risk = (
            "read_only" if catalog_risk == "read_only"
            else "controlled_write" if catalog_risk in {"mutating", "active_external"}
            else None
        )
        if expected_risk is None or risk_level != expected_risk:
            return False
        # A missing policy snapshot is not an implicit allow.
        if not self._policy_loaded:
            return False
        agent = self._policy_rules.get(("agent", agent_id))
        skill = self._policy_rules.get(("skill", skill_id))
        tool = self._policy_rules.get(("tool", tool_id))
        if not agent or not agent.enabled or agent.access_level not in {"execute", "controlled"}:
            return False
        if not skill or not skill.enabled or skill.access_level not in {"execute", "controlled"}:
            return False
        if not tool or not tool.enabled:
            return False
        if tool.access_level == "read":
            return risk_level == "read_only"
        if tool.access_level == "execute":
            return risk_level in {"read_only", "proposal"}
        if tool.access_level == "controlled":
            return risk_level in {"read_only", "proposal", "controlled_write"}
        return False

    @property
    def principal_id(self) -> str | None:
        return self._principal_id

    @property
    def grants(self) -> tuple[PlatformCapabilityGrant, ...]:
        return self._grants

    def replace(self, grants: tuple[PlatformCapabilityGrant, ...]) -> None:
        if not isinstance(grants, tuple):
            raise TypeError("grants must be a tuple")
        with self._lock:
            self._grants = grants
            self._usage = {}

    def allows(
        self,
        *,
        agent_id: str,
        skill_id: str,
        tool_id: str,
        action: str,
        resource: str,
        principal_id: str | None = None,
    ) -> bool:
        if self._principal_id is None or principal_id != self._principal_id:
            return False
        if self._principal_provider is not None:
            try:
                if self._principal_provider() != self._principal_id:
                    return False
            except Exception:
                return False
        return any(
            grant.allows(
                agent_id=agent_id,
                skill_id=skill_id,
                tool_id=tool_id,
                action=action,
                resource=resource,
            ) and self._plan_allows(
                agent_id=agent_id, skill_id=skill_id, tool_id=tool_id,
                risk_level=grant.risk_level,
            )
            for grant in self._grants
        )

    def matching_grant(
        self,
        *,
        agent_id: str,
        skill_id: str,
        tool_id: str,
        action: str,
        resource: str,
        principal_id: str | None = None,
        now: datetime | None = None,
    ) -> PlatformCapabilityGrant | None:
        if self._principal_id is None or principal_id != self._principal_id:
            return None
        if self._principal_provider is not None:
            try:
                if self._principal_provider() != self._principal_id:
                    return None
            except Exception:
                return None
        for grant in self._grants:
            if grant.allows(
                agent_id=agent_id,
                skill_id=skill_id,
                tool_id=tool_id,
                action=action,
                resource=resource,
                now=now,
            ) and self._plan_allows(
                agent_id=agent_id, skill_id=skill_id, tool_id=tool_id,
                risk_level=grant.risk_level,
            ):
                return grant
        return None

    def require(
        self,
        *,
        agent_id: str,
        skill_id: str,
        tool_id: str,
        action: str,
        resource: str,
        principal_id: str | None = None,
    ) -> PlatformCapabilityGrant:
        grant = self.matching_grant(
            agent_id=agent_id,
            skill_id=skill_id,
            tool_id=tool_id,
            action=action,
            resource=resource,
            principal_id=principal_id,
        )
        if grant is None:
            raise PermissionError("platform-capability-denied")
        max_calls = grant.limits.get("max_calls")
        if max_calls is not None:
            if (
                not isinstance(max_calls, int)
                or isinstance(max_calls, bool)
                or max_calls < 1
            ):
                raise PermissionError("platform-capability-invalid-limit")
            with self._lock:
                used = self._usage.get(grant.grant_id, 0)
                if used >= max_calls:
                    raise PermissionError("platform-capability-call-limit-exceeded")
                self._usage[grant.grant_id] = used + 1
        return grant
