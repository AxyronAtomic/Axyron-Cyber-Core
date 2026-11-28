"""Explicit catalog wiring for local service composition."""
from __future__ import annotations
from core.catalog.service import wire_catalog
from core.permissions.tool_registry import ToolRegistry

def build_catalog_runtime(*, orchestrator, authorizer, tool_registry: ToolRegistry | None = None):
    return wire_catalog(orchestrator=orchestrator, authorizer=authorizer, tool_registry=tool_registry)
