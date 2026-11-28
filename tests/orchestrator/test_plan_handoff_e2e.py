import asyncio, unittest
from core.audit import InMemoryAuditTrail
from core.contracts import TaskRequest
from core.event_bus.bus import EventBus
from core.identity import InMemoryIdentityStore, PrincipalType, SecurityPrincipal
from core.orchestrator.engine import Orchestrator
from core.orchestrator.planning import TaskPlanner, PlanStep, DelegationAuthority
from core.permissions import Capability, CapabilitySet, ToolPermission, ToolPermissionSet
from core.policy_engine.kernel import SecurityKernelAuthorizer
from core.state.store import InMemoryStateStore
from core.catalog.bootstrap import register_catalog_agents, register_catalog_tools
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.catalog.tool_policy import tool_risk
from core.permissions.tool_registry import ToolRegistry

class PlanHandoffE2ETests(unittest.TestCase):
    def test_plan_handoff_and_kernel_authorized_execution(self):
        async def run():
            ids=InMemoryIdentityStore(); ids.register(SecurityPrincipal('alice',PrincipalType.LOCAL_USER))
            ctx=ids.authenticate(ids.issue_credential('alice'))
            caps=CapabilitySet(); tps=ToolPermissionSet(); audit=InMemoryAuditTrail()
            kernel=SecurityKernelAuthorizer(identities=ids,capabilities=caps,audit=audit,tool_permissions=tps)
            bus=EventBus(); orch=Orchestrator(authorizer=kernel,state=InMemoryStateStore(),events=bus)
            ar=AgentRegistry(); tr=ToolCatalogRegistry(); tools=ToolRegistry()
            register_catalog_tools(tools,tr); register_catalog_agents(orch,tool_registry=tools,authorizer=kernel,agent_registry=ar,tool_catalog=tr)
            a1=ar.get_agent('agent.ai_architect_agent'); a2=ar.get_agent('agent.backend_engineering_agent')
            caps.grant(Capability('c1','alice','task.execute',f'task:{a1.supported_tasks[0]}:*',agent_id=a1.agent_id))
            caps.grant(Capability('c2','alice','task.execute',f'task:{a2.supported_tasks[0]}:*',agent_id=a2.agent_id))
            for a in (a1,a2):
                sk=ar.list_skills(a.agent_id)[0]
                for tid in sk.allowed_tools:
                    m=tools.get(tid).manifest
                    res='*' if tool_risk(tid)=='read_only' else f'tool:{tid}:approved:*'
                    tps.grant(ToolPermission(f'p:{a.agent_id}:{tid}',a.agent_id,tid,'execute',res,True,m.version,m.handler_digest))
            planner=TaskPlanner()
            plan=planner.create('task-e2e','alice',[
                PlanStep('s1','agent.execute.agent.ai_architect_agent','example.com',a1.agent_id,parameters={'skill_id':ar.list_skills(a1.agent_id)[0].skill_id,'input':{'target':'example.com','parameters':{}}},handoff_required=False),
                PlanStep('s2','agent.execute.agent.backend_engineering_agent','example.com',a2.agent_id,depends_on=('s1',),parameters={'skill_id':ar.list_skills(a2.agent_id)[0].skill_id,'input':{'target':'example.com','parameters':{}}}),
            ])
            authority=DelegationAuthority(validator=lambda h: h.principal_id=='alice' and h.task_id==plan.task_id)
            results=await orch.execute_plan(plan, auth_context=ctx, handoff_authority=authority, max_step_attempts=2)
            self.assertEqual([r.status.value for r in results], ['succeeded','succeeded'])
            events=[e for e in bus.events if e.name in {'plan.handoff.consumed','plan.step.completed','plan.completed'}]
            self.assertTrue(any(e.name=='plan.handoff.consumed' for e in events))
            self.assertTrue(any(e.name=='plan.completed' for e in events))
        asyncio.run(run())

if __name__=='__main__': unittest.main()
