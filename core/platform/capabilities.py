"""Platform-issued capability grants for the local Core policy boundary.

The Platform is the source of entitlement for a registered installation. This
module keeps the remote grant data immutable in memory and exposes exact
agent/skill/tool matching. It never grants a capability by default.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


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


class PlatformCapabilitySet:
    """Fail-closed in-memory snapshot of Platform grants."""

    def __init__(self, grants: tuple[PlatformCapabilityGrant, ...] = ()) -> None:
        self._grants = grants

    @property
    def grants(self) -> tuple[PlatformCapabilityGrant, ...]:
        return self._grants

    def replace(self, grants: tuple[PlatformCapabilityGrant, ...]) -> None:
        if not isinstance(grants, tuple):
            raise TypeError("grants must be a tuple")
        self._grants = grants

    def allows(
        self,
        *,
        agent_id: str,
        skill_id: str,
        tool_id: str,
        action: str,
        resource: str,
    ) -> bool:
        return any(
            grant.allows(
                agent_id=agent_id,
                skill_id=skill_id,
                tool_id=tool_id,
                action=action,
                resource=resource,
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
        now: datetime | None = None,
    ) -> PlatformCapabilityGrant | None:
        for grant in self._grants:
            if grant.allows(
                agent_id=agent_id,
                skill_id=skill_id,
                tool_id=tool_id,
                action=action,
                resource=resource,
                now=now,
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
    ) -> PlatformCapabilityGrant:
        grant = self.matching_grant(
            agent_id=agent_id,
            skill_id=skill_id,
            tool_id=tool_id,
            action=action,
            resource=resource,
        )
        if grant is None:
            raise PermissionError("platform-capability-denied")
        return grant
