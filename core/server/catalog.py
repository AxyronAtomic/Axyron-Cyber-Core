"""Server-side catalog projection and execution eligibility.

Catalog visibility is not execution permission. A job is admitted only when
the tenant entitlement covers the agent, the skill belongs to that agent, and
the selected analyze mode maps to at least one read-only tool.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.catalog.tool_policy import tool_risk
from core.server.entitlements import Entitlement


class CatalogError(ValueError):
    def __init__(self, code: str, *, status: int = 400) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


@dataclass(frozen=True, slots=True)
class ExecutionPlan:
    agent_id: str
    skill_id: str
    tools: tuple[str, ...]
    timeout_seconds: float


@lru_cache(maxsize=1)
def registries() -> tuple[AgentRegistry, ToolCatalogRegistry]:
    return AgentRegistry(), ToolCatalogRegistry()


def _agent_index(agent_id: str) -> int | None:
    agents = registries()[0].list_agents()
    for index, agent in enumerate(agents):
        if agent.agent_id == agent_id:
            return index
    return None


def entitlement_agent_ids(entitlement: Entitlement) -> tuple[str, ...]:
    agents, _ = registries()
    known = {agent.agent_id for agent in agents.list_agents()}
    limit = entitlement.limits["enabled_agents"]
    if entitlement.agents:
        selected = tuple(agent for agent in entitlement.agents if agent in known)[:limit]
    else:
        selected = tuple(
            agent.agent_id for agent in agents.list_agents()[:limit]
        )
    return selected


def require_agent_entitlement(entitlement: Entitlement, agent_id: str) -> None:
    entitled = set(entitlement_agent_ids(entitlement))
    if agent_id not in entitled:
        raise CatalogError("agent-not-entitled", status=403)
    # Defence in depth: enforce the numeric ceiling even if an explicit list
    # was supplied by the Platform.
    index = _agent_index(agent_id)
    if index is None or index >= entitlement.limits["enabled_agents"]:
        raise CatalogError("agent-not-entitled", status=403)


def list_agents(entitlement: Entitlement, *, domain: str | None = None) -> list[dict[str, Any]]:
    agents, _ = registries()
    entitled = set(entitlement_agent_ids(entitlement))
    result = []
    for spec in agents.list_agents():
        if spec.agent_id not in entitled:
            continue
        if domain and spec.domain != domain:
            continue
        result.append({
            "agent_id": spec.agent_id,
            "name": spec.name,
            "domain": spec.domain,
            "description": spec.description,
            "skills": [item.skill_id for item in agents.list_skills(spec.agent_id)],
            "tools": list(spec.allowed_tools),
            "timeout_seconds": spec.timeout_seconds,
            "executable_modes": ["analyze"],
        })
    return result


def show_agent(entitlement: Entitlement, agent_id: str) -> dict[str, Any]:
    require_agent_entitlement(entitlement, agent_id)
    agents, tools = registries()
    spec = agents.get_agent(agent_id)
    assert spec is not None
    skill_rows = []
    for skill in agents.list_skills(agent_id):
        usable = [tool for tool in skill.allowed_tools
                  if tool in spec.allowed_tools and tool_risk(tool) == "read_only"]
        skill_rows.append({
            "skill_id": skill.skill_id,
            "name": skill.name,
            "read_only_tools": usable,
            "analyze_available": bool(usable),
            "required_permissions": list(skill.required_permissions),
        })
    return {
        "agent_id": spec.agent_id,
        "name": spec.name,
        "domain": spec.domain,
        "description": spec.description,
        "trust_level": spec.trust_level,
        "skills": skill_rows,
        "allowed_tools": list(spec.allowed_tools),
        "execution_profiles": ["analyze"],
    }


def list_tools(entitlement: Entitlement) -> list[dict[str, Any]]:
    _, catalog = registries()
    items = []
    for spec in catalog.list_tools():
        risk = tool_risk(spec.tool_id)
        items.append({
            "tool_id": spec.tool_id,
            "name": spec.name,
            "risk": risk,
            "executable_on_server": risk == "read_only",
            "requires_approval": risk in {"mutating", "active_external"},
            "requires_network": risk == "active_external",
            "handler_attached": spec.handler is not None,
        })
    return items


def resolve_execution(entitlement: Entitlement, *, agent_id: str,
                      skill_id: str | None, mode: str) -> ExecutionPlan:
    if mode != "analyze":
        raise CatalogError("execution-mode-not-supported", status=400)
    require_agent_entitlement(entitlement, agent_id)
    agents, _ = registries()
    spec = agents.get_agent(agent_id)
    if spec is None:
        raise CatalogError("agent-not-found", status=404)
    skills = agents.list_skills(agent_id)
    if skill_id is None:
        selected = None
        for skill in skills:
            usable = [tool for tool in skill.allowed_tools
                      if tool in spec.allowed_tools and tool_risk(tool) == "read_only"]
            if usable:
                selected = skill
                break
        if selected is None:
            raise CatalogError("agent-has-no-read-only-analysis-skill", status=409)
        skill = selected
    else:
        skill = agents.get_skill(skill_id)
        if skill is None or skill.agent_id != agent_id:
            raise CatalogError("skill-not-found-for-agent", status=404)
    usable = tuple(
        tool for tool in skill.allowed_tools
        if tool in spec.allowed_tools and tool_risk(tool) == "read_only"
    )
    if not usable:
        raise CatalogError("no-read-only-tool-for-analyze-mode", status=409)
    return ExecutionPlan(
        agent_id=agent_id, skill_id=skill.skill_id, tools=usable,
        timeout_seconds=float(spec.timeout_seconds),
    )
