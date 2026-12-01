"""Static catalog contract matrix; this module never executes tool handlers.

A registered handler is not proof that a capability is operational. Real
execution must be exercised through AuthorizedToolExecutor with a live
identity, exact grants, Security Kernel decision and any required approval.
"""
from __future__ import annotations

from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.catalog.tool_policy import tool_risk
from core.catalog.skill_tool_requirements import FALLBACK_REVIEW_REQUIRED


def build_runtime_matrix() -> dict:
    agents = AgentRegistry()
    tools = ToolCatalogRegistry()
    tool_by_id = {tool.tool_id: tool for tool in tools.list_tools()}
    agent_by_id = {agent.agent_id: agent for agent in agents.list_agents()}

    skill_rows = []
    for skill in agents.list_skills():
        agent = agent_by_id.get(skill.agent_id)
        allowed_by_agent = set(agent.allowed_tools) if agent is not None else set()
        declared = set(skill.allowed_tools)
        missing_tools = sorted(tool_id for tool_id in declared if tool_id not in tool_by_id)
        agent_mismatches = sorted(declared - allowed_by_agent)
        is_review_fallback = skill.skill_id in FALLBACK_REVIEW_REQUIRED and not declared
        status = (
            "FALLBACK_REVIEW"
            if is_review_fallback
            else "DECLARED"
            if agent is not None and declared and not missing_tools and not agent_mismatches
            else "FAIL"
        )
        skill_rows.append({
            "skill_id": skill.skill_id,
            "agent_id": skill.agent_id,
            "allowed_tools": sorted(declared),
            "missing_tools": missing_tools,
            "tools_outside_agent_allowlist": agent_mismatches,
            "status": status,
            "execution_status": "NOT_RUN_AUTHORIZATION_REQUIRED",
        })

    tool_rows = []
    for tool in tools.list_tools():
        risk = tool_risk(tool.tool_id)
        handler_attached = callable(tool.handler)
        status = "REGISTERED" if handler_attached and risk != "unknown" else "FAIL"
        tool_rows.append({
            "tool_id": tool.tool_id,
            "risk": risk,
            "handler_attached": handler_attached,
            "status": status,
            "execution_status": "NOT_RUN_AUTHORIZATION_REQUIRED",
        })

    return {
        "summary": {
            "skills": {
                "total": len(skill_rows),
                "DECLARED": sum(row["status"] == "DECLARED" for row in skill_rows),
                "FALLBACK_REVIEW": sum(row["status"] == "FALLBACK_REVIEW" for row in skill_rows),
                "FAIL": sum(row["status"] == "FAIL" for row in skill_rows),
                "execution_not_run": len(skill_rows),
            },
            "tools": {
                "total": len(tool_rows),
                "REGISTERED": sum(row["status"] == "REGISTERED" for row in tool_rows),
                "FAIL": sum(row["status"] == "FAIL" for row in tool_rows),
                "execution_not_run": len(tool_rows),
            },
        },
        "execution_note": (
            "This is a static catalog/contract report. It does not execute "
            "skills or handlers and cannot establish operational capability."
        ),
        "skills": skill_rows,
        "tools": tool_rows,
    }
