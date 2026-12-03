"""Bootstrap catalog tools and agents into existing core registries/orchestrator."""
from __future__ import annotations
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.catalog.agent_runtime import build_catalog_runtime_agents
from core.permissions.tool_registry import ToolRegistry
from core.permissions.tool_executor import AuthorizedToolExecutor
from core.platform.capabilities import PlatformCapabilitySet

def register_catalog_tools(tool_registry: ToolRegistry, catalog: ToolCatalogRegistry | None = None, inference_provider=None, audit_trail=None, cloud_manager_handler=None) -> int:
    catalog = catalog or ToolCatalogRegistry()
    if inference_provider is not None:
        if audit_trail is None:
            raise ValueError("audit_trail is required for Platform inference tool wiring")
        if not callable(getattr(inference_provider, "generate", None)):
            raise TypeError("inference_provider must implement generate()")
        existing = tool_registry.get("llm_inference")
        if existing is not None:
            current = existing.handler
            if not (
                callable(getattr(current, "execute_authorized", None))
                and getattr(current, "provider", None) is inference_provider
                and getattr(current, "audit_trail", None) is audit_trail
            ):
                raise RuntimeError(
                    "tool registry already contains a different llm_inference handler; "
                    "refusing to retain a stale or unauthenticated provider"
                )
    count = 0
    for spec in catalog.list_tools():
        if spec.handler is None: continue
        handler = spec.handler
        if spec.tool_id == "cloud_manager" and cloud_manager_handler is not None:\n            if not callable(getattr(cloud_manager_handler, "execute_authorized", None)):\n                raise TypeError("cloud_manager_handler must implement execute_authorized()")\n            handler = cloud_manager_handler\n        if spec.tool_id == "llm_inference" and inference_provider is not None:
            if audit_trail is None:
                raise ValueError("audit_trail is required for Platform inference tool wiring")
            from core.catalog.tools import build_platform_llm_inference_handler
            handler = build_platform_llm_inference_handler(inference_provider, audit_trail)
        if tool_registry.get(spec.tool_id) is None:
            from core.permissions.tool_registry import ToolManifest, handler_digest
            tool_registry.register(ToolManifest(tool_id=spec.tool_id, name=spec.name, version="1.0.0", provenance="core.catalog.tools", handler_digest=handler_digest(handler), enabled=True, input_schema=spec.args_schema, output_schema=spec.output_schema), handler)
            count += 1
    return count


def register_catalog_agents(orchestrator, *, tool_registry: ToolRegistry, authorizer, agent_registry: AgentRegistry | None = None, tool_catalog: ToolCatalogRegistry | None = None, platform_capabilities: PlatformCapabilitySet | None = None, inference_provider=None) -> list[str]:
    agent_registry = agent_registry or AgentRegistry()
    tool_catalog = tool_catalog or ToolCatalogRegistry()
    executor = AuthorizedToolExecutor(authorizer=authorizer, registry=tool_registry, platform_capabilities=platform_capabilities, inference_provider=inference_provider)
    ids=[]
    for agent in build_catalog_runtime_agents(agents=agent_registry, tools=tool_catalog, executor=executor, platform_capabilities=platform_capabilities):
        try:
            orchestrator.register(agent)
        except ValueError:
            pass
        ids.append(agent.manifest.agent_id)
    return ids
