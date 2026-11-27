"""Tool gateway baseline: no direct execution authority from model output."""
from __future__ import annotations
from dataclasses import dataclass


@dataclass(frozen=True)
class ToolExecutionRequest:
    tool_name: str
    args: dict
    principal_id: str
    task_id: str


class ToolGateway:
    def __init__(self, allow: set[str] | None = None):
        self.allow = set(allow or [])

    def authorize(self, req: ToolExecutionRequest) -> bool:
        return req.tool_name in self.allow
