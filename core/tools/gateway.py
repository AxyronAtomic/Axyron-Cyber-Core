"""Tool gateway: fail-closed allowlist + policy + audit hook. No model authority."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Callable, Any
from core.tools.policy import ToolPolicyDecision, default_tool_policy


@dataclass(frozen=True)
class ToolExecutionRequest:
    tool_name: str
    args: dict
    principal_id: str
    task_id: str


class ToolGateway:
    def __init__(self, allow: set[str] | None = None, audit_hook: Callable[[dict[str, Any]], None] | None = None,
                 policy: Callable[..., ToolPolicyDecision] | None = None):
        self.allow = set(allow or [])
        self.audit_hook = audit_hook
        self.policy = policy or (lambda req: default_tool_policy(allowed_tools=self.allow, req=req))

    def authorize(self, req: ToolExecutionRequest) -> ToolPolicyDecision:
        decision = self.policy(req=req)
        if self.audit_hook:
            self.audit_hook({"tool": req.tool_name, "principal_id": req.principal_id, "task_id": req.task_id, "allowed": decision.allowed, "reason": decision.reason})
        return decision
