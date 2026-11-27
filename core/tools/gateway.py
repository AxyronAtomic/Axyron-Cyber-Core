"""Tool gateway: fail-closed allowlist + policy + audit hook. No model authority."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Callable, Any
from core.contracts import AgentManifest, TaskRequest
from core.tools.policy import ToolPolicyDecision, default_tool_policy


@dataclass(frozen=True)
class ToolExecutionRequest:
    tool_name: str
    args: dict
    principal_id: str
    task_id: str
    agent_id: str = ""
    auth_context: Any | None = None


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
        if req.auth_context is None or not req.agent_id:
            return ToolPolicyDecision(False, "security kernel context required")
        manifest = AgentManifest(agent_id=req.agent_id, name=req.agent_id, supported_task_types=frozenset({"tool.execute"}))
        task = TaskRequest(task_type="tool.execute", target=req.tool_name, requested_by=req.principal_id, parameters={"args": req.args})
        try:
            fn = getattr(self.authorizer, "revalidate", None) or getattr(self.authorizer, "authorize", None)
            decision = fn(task, req.agent_id, agent_manifest=manifest, auth_context=req.auth_context)
            if hasattr(decision, "__await__"):
                return ToolPolicyDecision(False, "async authorizer not supported in sync gateway")
            allowed = bool(getattr(decision, "allowed", False))
            reason = str(getattr(decision, "reason", "denied"))
            return ToolPolicyDecision(allowed, reason)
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
