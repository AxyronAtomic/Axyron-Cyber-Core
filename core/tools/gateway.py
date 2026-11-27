"""Tool gateway baseline: no direct execution authority from model output."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Callable, Any


@dataclass(frozen=True)
class ToolExecutionRequest:
    tool_name: str
    args: dict
    principal_id: str
    task_id: str


class ToolGateway:
    def __init__(self, allow: set[str] | None = None, audit_hook: Callable[[dict[str, Any]], None] | None = None):
        self.allow = set(allow or [])
        self.audit_hook = audit_hook

    def authorize(self, req: ToolExecutionRequest) -> bool:
        allowed = req.tool_name in self.allow and isinstance(req.args, dict) and bool(req.principal_id) and bool(req.task_id)
        if self.audit_hook:
            self.audit_hook({"tool": req.tool_name, "principal_id": req.principal_id, "task_id": req.task_id, "allowed": allowed})
        return allowed
