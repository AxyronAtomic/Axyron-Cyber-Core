"""Short-lived, explicit capabilities with fail-closed matching."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone

def resource_matches(pattern: str, requested: str) -> bool:
    """Exact match, or one explicitly scoped trailing ``:*`` wildcard.

    A wildcard is only honoured when it follows at least two resource segments
    (for example ``task:scan:*``). Bare ``*`` and mid-string wildcards are
    rejected so a grant can never silently widen into another namespace.
    """
    if not isinstance(pattern, str) or not isinstance(requested, str):
        return False
    if pattern == requested:
        return True
    if (pattern.endswith(":*") and pattern.count("*") == 1
            and pattern.count(":") >= 2):
        prefix = pattern[:-1]
        return len(requested) > len(prefix) and requested.startswith(prefix)
    return False


@dataclass(frozen=True, slots=True)
class Capability:
    capability_id: str
    principal_id: str
    action: str
    resource: str
    expires_at: datetime | None = None
    revoked: bool = False
    agent_id: str | None = None

    def __post_init__(self) -> None:
        for name in ("capability_id", "principal_id", "action", "resource"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if self.agent_id is not None and (
            not isinstance(self.agent_id, str) or not self.agent_id.strip()
        ):
            raise ValueError("agent_id must be a non-empty string when provided")
        if not isinstance(self.revoked, bool):
            raise TypeError("revoked must be a boolean")
        if self.expires_at is not None:
            if not isinstance(self.expires_at, datetime) or self.expires_at.tzinfo is None:
                raise ValueError("expires_at must be timezone-aware")

    def valid_for(self, principal_id: str, action: str, resource: str,
                  now: datetime | None = None, agent_id: str | None = None) -> bool:
        if (self.revoked or self.principal_id != principal_id
                or self.action != action
                or not resource_matches(self.resource, resource)):
            return False
        if self.agent_id is not None and self.agent_id != agent_id:
            return False
        if self.expires_at is not None:
            current = now or datetime.now(timezone.utc)
            if current.tzinfo is None or current >= self.expires_at:
                return False
        return True

class CapabilitySet:
    def __init__(self) -> None:
        self._items: dict[str, Capability] = {}

    def grant(self, capability: Capability) -> None:
        if capability.capability_id in self._items:
            raise ValueError("capability already exists")
        self._items[capability.capability_id] = capability

    def revoke(self, capability_id: str) -> None:
        item = self._items.get(capability_id)
        if item is not None:
            self._items[capability_id] = Capability(
                item.capability_id, item.principal_id, item.action, item.resource,
                item.expires_at, True, item.agent_id
            )

    def allows(self, principal_id: str, action: str, resource: str,
               agent_id: str | None = None) -> bool:
        return any(item.valid_for(principal_id, action, resource, agent_id=agent_id)
                   for item in self._items.values())
