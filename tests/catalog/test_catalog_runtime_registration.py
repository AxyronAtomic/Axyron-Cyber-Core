import unittest
from core.audit import InMemoryAuditTrail
from core.contracts import TaskRequest
from core.event_bus.bus import EventBus
from core.identity import InMemoryIdentityStore, PrincipalType, SecurityPrincipal
from core.orchestrator.engine import Orchestrator
from core.permissions import Capability, CapabilitySet
from core.permissions.tool import ToolPermission, ToolPermissionSet
from core.permissions.tool_registry import ToolRegistry
from core.policy_engine.kernel import SecurityKernelAuthorizer
from core.state.store import InMemoryStateStore
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.catalog.bootstrap import register_catalog_tools, register_catalog_agents

class CatalogRuntimeRegistrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.ids=InMemoryIdentityStore(); self.ids.register(SecurityPrincipal('alice',PrincipalType.LOCAL_USER))
        self.cred=self.ids.issue_credential('alice'); self.ctx=self.ids.authenticate(self.cred)
        self.caps=CapabilitySet(); self.audit=InMemoryAuditTrail(); self.tool_perms=ToolPermissionSet()
        self.tool_registry=ToolRegistry()
        self.kernel=SecurityKernelAuthorizer(identities=self.ids,capabilities=self.caps,audit=self.audit,tool_permissions=self.tool_perms)
        self.orch=Orchestrator(authorizer=self.kernel,state=InMemoryStateStore(),events=EventBus())
        self.agents=AgentRegistry(); self.tools=ToolCatalogRegistry()

    async def test_registers_68_tools_and_80_agents(self):
        ntools=register_catalog_tools(self.tool_registry,self.tools)
        ids=register_catalog_agents(self.orch, tool_registry=self.tool_registry, authorizer=self.kernel, agent_registry=self.agents, tool_catalog=self.tools)
        self.assertEqual(ntools,68)
        self.assertEqual(len(ids),80)
        self.assertEqual(len(getattr(self.tool_registry, "_items")),68)

    async def test_catalog_skill_cannot_override_authorized_task_target(self):
        register_catalog_tools(self.tool_registry,self.tools)
        register_catalog_agents(self.orch, tool_registry=self.tool_registry, authorizer=self.kernel, agent_registry=self.agents, tool_catalog=self.tools)
        agent=self.agents.list_agents()[0]
        skill=self.agents.list_skills(agent.agent_id)[0]
        self.caps.grant(Capability('c-target','alice','task.execute',f'task:{agent.supported_tasks[0]}:*',agent_id=agent.agent_id))
        tid=skill.allowed_tools[0]
        tool=self.tool_registry.get(tid).manifest
        self.tool_perms.grant(ToolPermission('p-target',agent.agent_id,tid,'execute','*',True,tool.version,tool.handler_digest))
        result=await self.orch.submit(
            TaskRequest(
                agent.supported_tasks[0], 'authorized.example', 'alice',
                {'skill_id':skill.skill_id,'input':{'target':'attacker.example','parameters':{}}},
            ),
            auth_context=self.ctx,
        )
        self.assertEqual(result.status.value,'failed')
        self.assertIn('skill target must exactly match',result.error)

    async def test_catalog_agent_executes_authorized_skill(self):
        register_catalog_tools(self.tool_registry,self.tools)
        register_catalog_agents(self.orch, tool_registry=self.tool_registry, authorizer=self.kernel, agent_registry=self.agents, tool_catalog=self.tools)
        agent=self.agents.list_agents()[0]
        skill=self.agents.list_skills(agent.agent_id)[0]
        # allow task and first tool
        self.caps.grant(Capability('c1','alice','task.execute',f'task:{agent.supported_tasks[0]}:*',agent_id=agent.agent_id))
        tid=skill.allowed_tools[0]
        tool=self.tool_registry.get(tid).manifest
        self.tool_perms.grant(ToolPermission('p1',agent.agent_id,tid,'execute','*',True,tool.version,tool.handler_digest))
        res=await self.orch.submit(TaskRequest(agent.supported_tasks[0],'example.com','alice',{'skill_id':skill.skill_id,'input':{'target':'example.com','parameters':{}}}), auth_context=self.ctx)
        self.assertEqual(res.status.value,'succeeded')
        self.assertEqual(res.output['agent_id'],agent.agent_id)
        self.assertEqual(res.output['skill_id'],skill.skill_id)

if __name__=='__main__': unittest.main()
