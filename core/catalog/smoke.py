"""Deterministic local smoke: wire catalog, provision, authorize, execute one skill."""
from __future__ import annotations
import asyncio
from core.audit import InMemoryAuditTrail
from core.contracts import TaskRequest
from core.event_bus.bus import EventBus
from core.identity import InMemoryIdentityStore, PrincipalType, SecurityPrincipal
from core.orchestrator.engine import Orchestrator
from core.permissions import Capability, CapabilitySet, SQLiteToolPermissionStore, ToolPermissionSet
from core.permissions.tool_registry import ToolRegistry
from core.policy_engine.kernel import SecurityKernelAuthorizer
from core.state.store import InMemoryStateStore
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.catalog.bootstrap import register_catalog_agents, register_catalog_tools

async def run_catalog_smoke(agent_id: str | None = None):
    ids=InMemoryIdentityStore(); ids.register(SecurityPrincipal('smoke-user',PrincipalType.LOCAL_USER))
    cred=ids.issue_credential('smoke-user'); ctx=ids.authenticate(cred)
    caps=CapabilitySet(); tps=ToolPermissionSet(); audit=InMemoryAuditTrail()
    kernel=SecurityKernelAuthorizer(identities=ids,capabilities=caps,audit=audit,tool_permissions=tps)
    orch=Orchestrator(authorizer=kernel,state=InMemoryStateStore(),events=EventBus())
    ar=AgentRegistry(); tr=ToolCatalogRegistry(); tools=ToolRegistry()
    register_catalog_tools(tools,tr)
    register_catalog_agents(orch,tool_registry=tools,authorizer=kernel,agent_registry=ar,tool_catalog=tr)
    agent = ar.get_agent(agent_id) if agent_id else ar.list_agents()[0]
    if agent is None: raise ValueError('unknown agent')
    skill=ar.list_skills(agent.agent_id)[0]
    caps.grant(Capability(f"smoke-cap:{agent.agent_id}",'smoke-user','task.execute',f"task:{agent.supported_tasks[0]}:*",agent_id=agent.agent_id))
    from core.permissions.tool import ToolPermission
    for tid in skill.allowed_tools:
        m=tools.get(tid).manifest
        tps.grant(ToolPermission(f"smoke-tool:{agent.agent_id}:{tid}",agent.agent_id,tid,'execute','*',True,m.version,m.handler_digest))
    res=await orch.submit(TaskRequest(agent.supported_tasks[0],'example.com','smoke-user',{'skill_id':skill.skill_id,'input':{'target':'example.com','parameters':{}}}), auth_context=ctx)
    return {"status":res.status.value,"agent_id":agent.agent_id,"skill_id":skill.skill_id,"output":res.output,"error":res.error}
