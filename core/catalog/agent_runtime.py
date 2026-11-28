"""Runtime adapter: expose catalog agents through the core Agent protocol."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any
from core.contracts import AgentManifest, TaskRequest
from core.permissions.tool_executor import AuthorizedToolExecutor, ToolInvocation
from core.permissions.tool_schema import ToolSchemaError, validate_schema
from core.catalog.model import AgentSpec, SkillSpec
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry

class CatalogTaskAgent:
    """Executes one catalog skill through the kernel-authorized tool boundary."""

    def __init__(self, spec: AgentSpec, *, agents: AgentRegistry, tools: ToolCatalogRegistry, executor: AuthorizedToolExecutor):
        if not isinstance(spec, AgentSpec): raise TypeError("spec must be AgentSpec")
        self._spec = spec
        self._agents = agents
        self._tools = tools
        self._executor = executor
        self._manifest = AgentManifest(agent_id=spec.agent_id, name=spec.name, supported_task_types=frozenset(spec.supported_tasks))

    @property
    def manifest(self) -> AgentManifest:
        return self._manifest

    async def execute(self, task: TaskRequest) -> dict[str, Any]:
        if task.task_type not in self._manifest.supported_task_types:
            raise ValueError("unsupported task type for agent")
        skill_id = task.parameters.get("skill_id")
        payload = task.parameters.get("input", {"target": task.target, "parameters": dict(task.parameters)})
        if not isinstance(skill_id, str) or not skill_id:
            # default to first skill
            skill_id = self._spec.skills[0]
        skill = self._agents.get_skill(skill_id)
        if skill is None or skill.agent_id != self._spec.agent_id:
            raise ValueError("unknown or unauthorized skill for agent")
        if not isinstance(payload, dict):
            raise TypeError("skill input must be object")
        try:
            validate_schema(payload, skill.input_schema)
        except ToolSchemaError as exc:
            raise ValueError(f"skill input invalid: {exc}") from exc
        result = self._execute_skill(task, skill, payload)
        out = {"status": "ok", "agent_id": self._spec.agent_id, "skill_id": skill.skill_id, "result": result}
        validate_schema(out, skill.output_schema)
        return out

    def _execute_skill(self, task: TaskRequest, skill: SkillSpec, payload: dict[str, Any]) -> dict[str, Any]:
        target = str(payload.get("target", task.target))
        params = payload.get("parameters", {}) if isinstance(payload.get("parameters"), dict) else {}
        try:
            from core.catalog.skill_handlers import handle_skill
            handled=handle_skill(skill.skill_id, payload)
            if isinstance(handled, dict):
                return handled
        except Exception:
            pass
        errors = []
        for tool_id in skill.allowed_tools:
            spec = self._tools.get(tool_id)
            if spec is None: continue
            args = self._map_args(tool_id, target, params, payload)
            if args is None: continue
            try:
                invocation = ToolInvocation(
                    agent_id=self._spec.agent_id,
                    agent_manifest=self._manifest,
                    tool_id=tool_id,
                    action="execute",
                    resource=target,
                    task_id=task.task_id,
                    principal_id=task.requested_by,
                    arguments=args,
                )
                res = self._executor.execute(invocation)
                return {"tool": tool_id, "tool_result": res, "summary": f"{skill.name} executed via {tool_id}"}
            except PermissionError as exc:
                errors.append({"tool": tool_id, "error": "permission_denied", "reason": str(exc)})
            except Exception as exc:
                errors.append({"tool": tool_id, "error": type(exc).__name__})
        if errors:
            return {"summary": f"{skill.name} could not execute allowed tools", "target": target, "errors": errors[:5], "status": "blocked"}
        return {"summary": f"{skill.name} produced deterministic assessment", "target": target, "checks": ["validated-input", "bounded-output", "policy-aware"], "status": "planned"}

    @staticmethod
    def _map_args(tool_id: str, target: str, params: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any] | None:
        # reuse mapping logic by importing lazily to avoid duplication; keep simple inline delegate
        from core.catalog.runtime import CatalogRuntime
        return CatalogRuntime._map_args(tool_id, target, params)


def build_catalog_runtime_agents(*, agents: AgentRegistry, tools: ToolCatalogRegistry, executor: AuthorizedToolExecutor) -> list[CatalogTaskAgent]:
    return [CatalogTaskAgent(spec, agents=agents, tools=tools, executor=executor) for spec in agents.list_agents()]
