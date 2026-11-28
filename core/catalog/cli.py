"""CLI helpers for catalog inspection and controlled bootstrap."""
from __future__ import annotations
import json
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry

def cmd_catalog_list(kind: str) -> int:
    ar=AgentRegistry(); tr=ToolCatalogRegistry()
    if kind=='agents':
        print(json.dumps([{"agent_id":a.agent_id,"name":a.name,"domain":a.domain,"skills":len(a.skills)} for a in ar.list_agents()], indent=2))
        return 0
    if kind=='skills':
        print(json.dumps([{"skill_id":s.skill_id,"name":s.name,"agent_id":s.agent_id} for s in ar.list_skills()], indent=2))
        return 0
    if kind=='tools':
        print(json.dumps([{"tool_id":t.tool_id,"name":t.name,"required_permissions":list(t.required_permissions)} for t in tr.list_tools()], indent=2))
        return 0
    raise ValueError('kind must be agents|skills|tools')
