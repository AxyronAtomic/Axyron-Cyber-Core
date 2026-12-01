"""Service wiring for catalog agents/tools."""
from __future__ import annotations
from core.catalog.bootstrap import register_catalog_agents, register_catalog_tools
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.permissions.tool_registry import ToolRegistry
from core.platform.agent import PlatformInferenceAgent
from core.platform.capabilities import PlatformCapabilitySet


def wire_catalog(
    *,
    orchestrator,
    authorizer,
    tool_registry: ToolRegistry | None = None,
    inference_provider=None,
    platform_capabilities: PlatformCapabilitySet | None = None,
    evidence_store=None,
    audit_trail=None,
):
    if (evidence_store is None) != (audit_trail is None):
        raise ValueError("evidence_store and audit_trail must be provided together")
    evidence_handler = None
    if evidence_store is not None:
        from core.evidence.tool import AuthorizedEvidenceTool
        evidence_handler = AuthorizedEvidenceTool(evidence_store, audit_trail)

    tool_registry = tool_registry or ToolRegistry()
    ar = AgentRegistry()
    tr = ToolCatalogRegistry(evidence_handler=evidence_handler)
    if evidence_handler is not None:
        existing_evidence = tool_registry.get("evidence_store")
        if existing_evidence is not None and existing_evidence.handler is not evidence_handler:
            raise RuntimeError(
                "tool registry already contains a different evidence_store handler; "
                "refusing to silently retain an unavailable or stale backend"
            )
    tools_registered = register_catalog_tools(tool_registry, tr, inference_provider=inference_provider)
    agents = register_catalog_agents(
        orchestrator,
        tool_registry=tool_registry,
        authorizer=authorizer,
        agent_registry=ar,
        tool_catalog=tr,
        platform_capabilities=platform_capabilities,
        inference_provider=inference_provider,
    )
    inference_registered = False
    if inference_provider is not None:
        orchestrator.register(
            PlatformInferenceAgent(inference_provider, platform_capabilities=platform_capabilities)
        )
        inference_registered = True
    return {
        "tools_registered": tools_registered,
        "agents_registered": len(agents) + int(inference_registered),
        "inference_agent_registered": inference_registered,
        "tool_registry": tool_registry,
        "agent_registry": ar,
        "tool_catalog": tr,
        "evidence_enabled": evidence_handler is not None,
    }
