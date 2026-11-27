"""Policy/audit hooks for tool execution decisions."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class ToolPolicyDecision:
    allowed: bool
    reason: str


def default_tool_policy(*, allowed_tools: set[str], req: Any) -> ToolPolicyDecision:
    if req.tool_name not in allowed_tools:
        return ToolPolicyDecision(False, "tool not allowlisted")
    if not isinstance(req.args, dict):
        return ToolPolicyDecision(False, "args must be dict")
    if not req.principal_id or not req.task_id:
        return ToolPolicyDecision(False, "missing principal/task context")
    return ToolPolicyDecision(True, "ok")
