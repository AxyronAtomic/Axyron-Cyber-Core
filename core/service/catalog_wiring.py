"""Explicit catalog wiring for local service composition."""
from __future__ import annotations
from core.catalog.service import wire_catalog
from core.permissions.tool_registry import ToolRegistry

def build_catalog_runtime(
    *,
    orchestrator,
    authorizer,
    tool_registry: ToolRegistry | None = None,
    evidence_store=None,
    audit_trail=None,
    memory_store=None,
):
    return wire_catalog(
        orchestrator=orchestrator,
        authorizer=authorizer,
        tool_registry=tool_registry,
        evidence_store=evidence_store,
        audit_trail=audit_trail,
        memory_store=memory_store,
    )
