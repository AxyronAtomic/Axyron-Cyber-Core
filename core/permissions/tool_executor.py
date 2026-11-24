"""Tool execution boundary: authorization is mandatory before invocation."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Callable

from core.contracts import AgentManifest
from core.policy_engine.decision import PolicyDecision


@dataclass(frozen=True, slots=True)
class ToolInvocation:
    agent_id: str
    agent_manifest: AgentManifest
    tool_id: str
    action: str
    resource: str = "*"


class AuthorizedToolExecutor:
    """Execute registered tools only after Security Kernel authorization."""

    def __init__(self, *, authorizer: Any) -> None:
        self._authorizer = authorizer
        self._tools: dict[str, Callable[..., Any]] = {}

    def register(self, tool_id: str, handler: Callable[..., Any]) -> None:
        if not isinstance(tool_id, str) or not tool_id.strip():
            raise ValueError("tool_id must be a non-empty string")
        if not callable(handler):
            raise TypeError("tool handler must be callable")
        if tool_id in self._tools:
            raise ValueError(f"duplicate tool id: {tool_id}")
        self._tools[tool_id] = handler

    def authorize(self, invocation: ToolInvocation) -> PolicyDecision:
        return self._authorizer.authorize_tool(
            agent_id=invocation.agent_id,
            agent_manifest=invocation.agent_manifest,
            tool_id=invocation.tool_id,
            action=invocation.action,
            resource=invocation.resource,
        )

    def execute(self, invocation: ToolInvocation, *args: Any, **kwargs: Any) -> Any:
        decision = self.authorize(invocation)
        if not decision.allowed:
            raise PermissionError(f"Tool invocation denied: {decision.reason}")
        handler = self._tools.get(invocation.tool_id)
        if handler is None:
            raise LookupError(f"Unknown tool: {invocation.tool_id}")
        return handler(*args, **kwargs)
