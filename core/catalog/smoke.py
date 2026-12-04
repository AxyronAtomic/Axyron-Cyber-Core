""""Deterministic local smoke: wire catalog, provision, authorize, execute one skill."""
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
    from core.catalog.tool_policy import tool_risk
    for tid in skill.allowed_tools:
        m=tools.get(tid).manifest
        resource='*' if tool_risk(tid)=='read_only' else 'approved:*'
        tps.grant(ToolPermission(f"smoke-tool:{agent.agent_id}:{tid}",agent.agent_id,tid,'execute',resource,True,m.version,m.handler_digest))
    from core.permissions.tool_executor import AuthorizedToolExecutor, ToolInvocation
    tool_results={}
    if skill.allowed_tools:
        ex=AuthorizedToolExecutor(authorizer=kernel, registry=tools)
        for tid in skill.allowed_tools[:2]:
            inv=ToolInvocation(agent_id=agent.agent_id, agent_manifest=orch._agents[agent.agent_id].manifest, tool_id=tid, action='execute', resource='*' if tool_risk(tid)=='read_only' else 'approved:smoke', task_id='smoke', principal_id='smoke-user', auth_context=ctx, arguments={})
            try:
                # Authorization is inspected without invoking a handler or bypassing approval.
                dec=ex.authorize(inv)
                tool_results[tid]={'authorized':dec.allowed,'reason':dec.reason}
            except Exception as e:
                tool_results[tid]={'authorized':False,'reason':type(e).__name__}

    # cloud_manager has a deliberately strict schema and must receive a
    # project-scoped target plus the same project_id in its parameters.
    smoke_target='example.com'
    smoke_parameters={}
    if 'cloud_manager' in skill.allowed_tools:
        project_id='axyron-ci-smoke'
        smoke_target=f'railway:project:{project_id}'
        smoke_parameters={'provider':'railway','action':'status','project_id':project_id}

    res=await orch.submit(
        TaskRequest(
            agent.supported_tasks[0],
            smoke_target,
            'smoke-user',
            {'skill_id':skill.skill_id,'input':{'target':smoke_target,'parameters':smoke_parameters}},
        ),
        auth_context=ctx,
    )
    return {"status":res.status.value,"agent_id":agent.agent_id,"skill_id":skill.skill_id,"tool_auth":tool_results,"output":res.output,"error":res.error}
