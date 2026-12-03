"""Explicit, least-privilege provisioning for catalog agents/tools."""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from core.audit.trail import AuditEvent
from core.permissions.capability import Capability
from core.permissions.sqlite_store import SQLiteCapabilityStore
from core.permissions.sqlite_tool_store import SQLiteToolPermissionStore
from core.permissions.tool import ToolPermission
from core.permissions.tool_registry import ToolRegistry, handler_digest, ToolManifest
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.catalog.tool_policy import tool_risk
from core.service.local_api import initialize_local_audit_trail
from core.state.paths import default_audit_db_path, default_capability_db_path, default_tool_permission_db_path, prepare_state_directory

@dataclass(frozen=True, slots=True)
class CatalogProvisionResult:
    principal_id: str
    agent_ids: tuple[str, ...]
    capability_ids: tuple[str, ...]
    tool_permission_ids: tuple[str, ...]

def _safe_cap_id(principal_id:str, agent_id:str, task_type:str)->str:
    return f"catalog:{principal_id}:{agent_id}:{task_type}"

def _safe_tool_perm_id(principal_id:str, agent_id:str, tool_id:str, handler_digest_value:str)->str:
    return f"catalog-tool:{principal_id}:{agent_id}:{tool_id}:execute:{handler_digest_value}"


def provision_catalog_access(*, principal_id:str, agent_ids:list[str] | None=None, domains:list[str]|None=None, tool_ids:list[str]|None=None, tool_handlers:dict[str, Any]|None=None, audit_db:str|Path|None=None, capability_db:str|Path|None=None, tool_permission_db:str|Path|None=None) -> CatalogProvisionResult:
    if not isinstance(principal_id,str) or not principal_id.strip(): raise ValueError("principal_id required")
    principal_id=principal_id.strip()
    ar=AgentRegistry(); tr=ToolCatalogRegistry()
    selected=[]
    for a in ar.list_agents():
        if agent_ids and a.agent_id not in agent_ids: continue
        if domains and a.domain not in domains: continue
        selected.append(a)
    if agent_ids:
        missing=sorted(set(agent_ids)-{a.agent_id for a in selected})
        if missing: raise ValueError(f"unknown agent_ids: {missing}")
    if not selected: raise ValueError("no agents selected")
    requested_tool_ids = None
    if tool_ids is not None:
        if not tool_ids or any(not isinstance(tool_id, str) or not tool_id.strip() for tool_id in tool_ids):
            raise ValueError("tool_ids must be a non-empty list of tool identifiers")
        requested_tool_ids = set(tool_ids)
        available_tool_ids = {tool_id for agent in selected for tool_id in agent.allowed_tools}
        missing_tools = sorted(requested_tool_ids - available_tool_ids)
        if missing_tools:
            raise ValueError(f"tool_ids are not allowed by selected agents: {missing_tools}")

    # build tool registry for digest/version pinning
    treg=ToolRegistry()
    if tool_handlers is not None and not isinstance(tool_handlers, dict):
        raise TypeError("tool_handlers must be a dict mapping tool IDs to callable handlers")
    for spec in tr.list_tools():
        if spec.handler is None: continue
        handler = (tool_handlers or {}).get(spec.tool_id, spec.handler)
        if not callable(handler):
            raise TypeError(f"tool handler for {spec.tool_id} must be callable")
        m=ToolManifest(spec.tool_id,spec.name,"1.0.0","core.catalog.tools",handler_digest(handler),spec.args_schema,spec.output_schema)
        treg.register(m,handler)

    cap_path=prepare_state_directory(capability_db or default_capability_db_path())
    tool_path=prepare_state_directory(tool_permission_db or default_tool_permission_db_path())
    audit=initialize_local_audit_trail(audit_db or default_audit_db_path())
    try:
        caps=SQLiteCapabilityStore(cap_path)
        try:
            if not caps.integrity_check(): raise RuntimeError("capability db integrity failed")
            tps=SQLiteToolPermissionStore(tool_path)
            try:
                if not tps.integrity_check(): raise RuntimeError("tool permission db integrity failed")
                granted_caps=[]; granted_tools=[]
                for agent in selected:
                    for task_type in agent.supported_tasks:
                        cid=_safe_cap_id(principal_id,agent.agent_id,task_type)
                        cap=Capability(cid,principal_id,"task.execute",f"task:{task_type}:*",agent_id=agent.agent_id)
                        try:
                            caps.grant(cap); granted_caps.append(cid)
                            audit.append(AuditEvent.create(event_type="catalog.provision",principal_id=principal_id,action="capability.grant",resource=cap.resource,allowed=True,reason=cid))
                        except ValueError:
                            existing=caps.get(cid)
                            if existing is None or existing.revoked or (existing.principal_id,existing.action,existing.resource,existing.agent_id)!=(cap.principal_id,cap.action,cap.resource,cap.agent_id):
                                raise
                            granted_caps.append(cid)
                    for tool_id in agent.allowed_tools:
                        if requested_tool_ids is not None and tool_id not in requested_tool_ids:
                            continue
                        rt=treg.get(tool_id)
                        if rt is None: continue
                        risk=tool_risk(tool_id)
                        # fail-closed: mutating/active tools get scoped approval namespace, read-only wildcard
                        tool_resource='*' if risk=='read_only' else f"tool:{tool_id}:approved:*"
                        # Retire the pre-fingerprint permission ID used by older provisioning.
                        # The current grant is keyed by the exact registered handler digest.
                        tps.revoke(f"catalog-tool:{principal_id}:{agent.agent_id}:{tool_id}:execute")
                        pid=_safe_tool_perm_id(principal_id,agent.agent_id,tool_id,rt.manifest.handler_digest)
                        perm=ToolPermission(pid,agent.agent_id,tool_id,"execute",tool_resource,True,rt.manifest.version,rt.manifest.handler_digest)
                        try:
                            tps.grant(perm); granted_tools.append(pid)
                            audit.append(AuditEvent.create(event_type="catalog.provision",principal_id=principal_id,action="tool_permission.grant",resource=f"tool:{tool_id}:{tool_resource}",allowed=True,reason=f"{pid};risk={risk}"))
                        except ValueError:
                            if not tps.allows(agent.agent_id,tool_id,'execute',tool_resource,rt.manifest.version,rt.manifest.handler_digest):
                                raise
                            granted_tools.append(pid)
                return CatalogProvisionResult(principal_id, tuple(a.agent_id for a in selected), tuple(sorted(set(granted_caps))), tuple(sorted(set(granted_tools))))
            finally:
                tps.close()
        finally:
            caps.close()
    finally:
        audit.close()
