"""Tool execution boundary: registry + Security Kernel authorization are mandatory."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any

from core.contracts import AgentManifest
from core.policy_engine.decision import PolicyDecision
from core.permissions.tool_registry import ToolRegistry


@dataclass(frozen=True, slots=True)
class ToolInvocation:
    agent_id: str
    agent_manifest: AgentManifest
    tool_id: str
    action: str
    resource: str = "*"


class AuthorizedToolExecutor:
    def __init__(self, *, authorizer: Any, registry: ToolRegistry | None = None) -> None:
        self._authorizer = authorizer
        self._registry = registry or ToolRegistry()

    def register(self, manifest: Any, handler: Any) -> None:
        self._registry.register(manifest, handler)

    def authorize(self, invocation: ToolInvocation) -> PolicyDecision:
        registered = self._registry.get(invocation.tool_id)
        if registered is None or not self._registry.verify(invocation.tool_id):
            return PolicyDecision(False, "tool-missing-revoked-or-integrity-failed")
        return self._authorizer.authorize_tool(
            agent_id=invocation.agent_id,
            agent_manifest=invocation.agent_manifest,
            tool_id=invocation.tool_id,
            action=invocation.action,
            resource=invocation.resource,
            tool_version=registered.manifest.version,
            tool_digest=registered.manifest.handler_digest,
        )

    def execute(self, invocation: ToolInvocation, *args: Any, **kwargs: Any) -> Any:
        def authorize_and_dispatch(registered) -> Any:
            decision = self._authorizer.authorize_tool(
                agent_id=invocation.agent_id,
                agent_manifest=invocation.agent_manifest,
                tool_id=invocation.tool_id,
                action=invocation.action,
                resource=invocation.resource,
                tool_version=registered.manifest.version,
                tool_digest=registered.manifest.handler_digest,
            )
            if not decision.allowed:
                raise PermissionError(f"Tool invocation denied: {decision.reason}")
            return registered.handler(*args, **kwargs)

        return self._registry.execute_guarded(invocation.tool_id, authorize_and_dispatch)

    def revoke(self, tool_id: str) -> None:
        self._registry.revoke(tool_id)
