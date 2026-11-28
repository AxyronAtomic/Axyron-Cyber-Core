"""Tool gateway: fail-closed allowlist + policy + audit hook. No model authority."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Callable

from core.contracts import AgentManifest
from core.tools.policy import ToolPolicyDecision, default_tool_policy


@dataclass(frozen=True)
class ToolExecutionRequest:
    tool_name: str
    args: dict
    principal_id: str
    task_id: str
    agent_id: str = ""
    auth_context: Any | None = None
    agent_manifest: AgentManifest | None = None
    resource: str = "*"
    tool_version: str = "unknown"
    tool_digest: str = "unknown"


class ToolGateway:
    def __init__(self, allow: set[str] | None = None, audit_hook: Callable[[dict[str, Any]], None] | None = None,
                 policy: Callable[..., ToolPolicyDecision] | None = None,
                 authorizer: Any | None = None):
        self.allow = set(allow or [])
        self.audit_hook = audit_hook
        self.policy = policy or (lambda req: default_tool_policy(allowed_tools=self.allow, req=req))
        self.authorizer = authorizer

    def _authorize_with_kernel(self, req: ToolExecutionRequest) -> ToolPolicyDecision | None:
        if self.authorizer is None:
            return None
        if req.auth_context is None or not req.agent_id or req.agent_manifest is None:
            return ToolPolicyDecision(False, "security kernel context required")
        try:
            decision = self.authorizer.authorize_tool(
                agent_id=req.agent_id,
                agent_manifest=req.agent_manifest,
                tool_id=req.tool_name,
                action="tool.execute",
                resource=req.resource,
                principal_id=req.principal_id,
                auth_context=req.auth_context,
                tool_version=req.tool_version,
                tool_digest=req.tool_digest,
            )
            if hasattr(decision, "__await__"):
                return ToolPolicyDecision(False, "async authorizer not supported in sync gateway")
            return ToolPolicyDecision(bool(getattr(decision, "allowed", False)), str(getattr(decision, "reason", "denied")))
        except Exception:
            return ToolPolicyDecision(False, "security kernel authorization failed")

    def authorize(self, req: ToolExecutionRequest) -> ToolPolicyDecision:
        base = self.policy(req=req)
        if not base.allowed:
            decision = base
        else:
            kernel = self._authorize_with_kernel(req)
            decision = kernel if kernel is not None else base
        if self.audit_hook:
            self.audit_hook({"tool": req.tool_name, "principal_id": req.principal_id, "task_id": req.task_id, "agent_id": req.agent_id, "allowed": decision.allowed, "reason": decision.reason})
        return decision
