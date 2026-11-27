"""Adapter: specialist deterministic agents into orchestrator Agent protocol."""
from __future__ import annotations
from dataclasses import dataclass
from core.contracts import AgentManifest, TaskRequest
from core.agent_runtime.base import AgentExecutionContext
from security.specialist_agents.base import SpecialistAgentBase


@dataclass
class SpecialistRuntimeAgent:
    specialist: SpecialistAgentBase
    agent_id: str
    task_type: str
    name: str | None = None

    @property
    def manifest(self) -> AgentManifest:
        return AgentManifest(agent_id=self.agent_id, name=self.name or self.specialist.name, supported_task_types=frozenset({self.task_type}))

    async def execute(self, task: TaskRequest) -> dict[str, object]:
        raise RuntimeError("specialist agent requires execution context")

    async def execute_with_context(self, task: TaskRequest, context: AgentExecutionContext) -> dict[str, object]:
        await context.raise_if_cancelled()
        ctx = dict(task.parameters)
        ctx.setdefault("target", task.target)
        ctx.setdefault("requested_by", task.requested_by)
        finding = self.specialist.run(ctx)
        await context.raise_if_cancelled()
        return {
            "agent": finding.agent,
            "summary": finding.summary,
            "confidence": finding.confidence,
            "evidence": list(finding.evidence),
            "uncertainty": finding.uncertainty,
            "untrusted": True,
        }
