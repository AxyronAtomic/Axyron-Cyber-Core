"""Service wiring for catalog agents/tools."""
from __future__ import annotations
from core.catalog.bootstrap import register_catalog_agents, register_catalog_tools
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.permissions.tool_registry import ToolRegistry

def wire_catalog(*, orchestrator, authorizer, tool_registry: ToolRegistry | None = None):
    tool_registry = tool_registry or ToolRegistry()
    ar=AgentRegistry(); tr=ToolCatalogRegistry()
    t=register_catalog_tools(tool_registry, tr)
    a=register_catalog_agents(orchestrator, tool_registry=tool_registry, authorizer=authorizer, agent_registry=ar, tool_catalog=tr)
    return {"tools_registered":t,"agents_registered":len(a),"tool_registry":tool_registry,"agent_registry":ar,"tool_catalog":tr}
