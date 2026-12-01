"""Service wiring for catalog agents/tools."""
from __future__ import annotations
from core.catalog.bootstrap import register_catalog_agents, register_catalog_tools
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.permissions.tool_registry import ToolRegistry
from core.platform.agent import PlatformInferenceAgent
from core.platform.capabilities import PlatformCapabilitySet

def wire_catalog(*, orchestrator, authorizer, tool_registry: ToolRegistry | None = None, inference_provider=None, platform_capabilities: PlatformCapabilitySet | None = None):
    tool_registry = tool_registry or ToolRegistry()
    ar=AgentRegistry(); tr=ToolCatalogRegistry()
    t=register_catalog_tools(tool_registry, tr, inference_provider=inference_provider)
    a=register_catalog_agents(orchestrator, tool_registry=tool_registry, authorizer=authorizer, agent_registry=ar, tool_catalog=tr, platform_capabilities=platform_capabilities, inference_provider=inference_provider)
    inference_registered = False
    if inference_provider is not None:
        orchestrator.register(PlatformInferenceAgent(inference_provider, platform_capabilities=platform_capabilities))
        inference_registered = True
    return {"tools_registered":t,"agents_registered":len(a) + int(inference_registered),"inference_agent_registered":inference_registered,"tool_registry":tool_registry,"agent_registry":ar,"tool_catalog":tr}
