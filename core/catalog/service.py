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
    memory_store=None,
    cloud_manager_handler=None,
):
    if evidence_store is not None and audit_trail is None:
        raise ValueError("audit_trail is required when evidence storage is enabled")
    if (memory_store is not None or inference_provider is not None) and audit_trail is None:
        raise ValueError("audit_trail is required for memory access and Platform inference")
    if inference_provider is not None:
        if not callable(getattr(inference_provider, "generate", None)):
            raise TypeError("inference_provider must implement generate()")
        if platform_capabilities is None:
            raise ValueError("Platform capability snapshot is required for inference wiring")
    evidence_handler = None
    adapter_type = None
    if evidence_store is not None:
        from core.evidence.tool import AuthorizedEvidenceTool
        adapter_type = AuthorizedEvidenceTool

    tool_registry = tool_registry or ToolRegistry()
    existing_evidence = tool_registry.get("evidence_store")
    if existing_evidence is not None and evidence_store is not None:
        current = existing_evidence.handler
        if (
            isinstance(current, adapter_type)
            and current.store is evidence_store
            and current.audit_trail is audit_trail
        ):
            evidence_handler = current
        else:
            raise RuntimeError(
                "tool registry already contains a different evidence_store handler; "
                "refusing to silently retain an unavailable or stale backend"
            )
    elif evidence_store is not None:
        evidence_handler = adapter_type(evidence_store, audit_trail)

    memory_handler = None
    memory_adapter_type = None
    if memory_store is not None:
        from core.memory.tool import AuthorizedMemoryManagerTool
        memory_adapter_type = AuthorizedMemoryManagerTool
    existing_memory = tool_registry.get("memory_manager")
    if existing_memory is not None and memory_store is not None:
        current = existing_memory.handler
        if (isinstance(current, memory_adapter_type) and current.store is memory_store and current.audit_trail is audit_trail):
            memory_handler = current
        else:
            raise RuntimeError(
                "tool registry already contains a different memory_manager handler; "
                "refusing to silently retain an unavailable or stale backend"
            )
    elif memory_store is not None:
        memory_handler = memory_adapter_type(memory_store, audit_trail)

    ar = AgentRegistry()
    tr = ToolCatalogRegistry(
        evidence_handler=evidence_handler,
        memory_handler=memory_handler,
    )
    tools_registered = register_catalog_tools(
        tool_registry, tr, inference_provider=inference_provider, audit_trail=audit_trail,
        cloud_manager_handler=cloud_manager_handler,
    )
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
        "memory_enabled": memory_handler is not None,
    }
