"""Agent-bound, version-pinnable tool permissions."""
from __future__ import annotations
from dataclasses import dataclass

@dataclass(frozen=True, slots=True)
class ToolPermission:
    permission_id: str
    agent_id: str
    tool_id: str
    action: str
    resource: str = "*"
    enabled: bool = True
    tool_version: str | None = None
    tool_digest: str | None = None
    expires_at: str | None = None

    @staticmethod
    def _resource_matches(granted: str, requested: str) -> bool:
        if granted == "*": return True
        if granted.endswith(":*"):
            prefix=granted[:-1]
            return requested.startswith(prefix) and len(requested) > len(prefix)
        return granted == requested

    def allows(self, agent_id: str, tool_id: str, action: str, resource: str,
               tool_version: str | None = None, tool_digest: str | None = None, now=None) -> bool:
        if self.expires_at:
            from datetime import datetime, timezone
            try:
                exp=datetime.fromisoformat(self.expires_at)
                cur=now or datetime.now(timezone.utc)
                if cur.tzinfo is None: cur=cur.replace(tzinfo=timezone.utc)
                if exp.tzinfo is None: exp=exp.replace(tzinfo=timezone.utc)
                if cur >= exp: return False
            except Exception:
                return False
        return (
            self.enabled and self.agent_id == agent_id and self.tool_id == tool_id
            and self.action == action and self._resource_matches(self.resource, resource)
            and (self.tool_version is None or self.tool_version == tool_version)
            and (self.tool_digest is None or self.tool_digest == tool_digest)
        )

class ToolPermissionSet:
    def __init__(self) -> None:
        self._items: dict[str, ToolPermission] = {}

    def grant(self, permission: ToolPermission) -> None:
        if permission.permission_id in self._items:
            raise ValueError("tool permission already exists")
        if not permission.agent_id.strip() or not permission.tool_id.strip():
            raise ValueError("agent_id and tool_id are required")
        self._items[permission.permission_id] = permission

    def revoke(self, permission_id: str) -> None:
        item = self._items.get(permission_id)
        if item is not None:
            self._items[permission_id] = ToolPermission(
                item.permission_id, item.agent_id, item.tool_id, item.action,
                item.resource, False, item.tool_version, item.tool_digest,
            )

    def allows(self, agent_id: str, tool_id: str, action: str, resource: str,
               tool_version: str | None = None, tool_digest: str | None = None) -> bool:
        return any(item.allows(agent_id, tool_id, action, resource, tool_version, tool_digest)
                   for item in self._items.values())
