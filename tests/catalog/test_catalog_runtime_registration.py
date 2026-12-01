import unittest
from dataclasses import replace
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
from core.catalog.agent_runtime import CatalogTaskAgent
from core.permissions.tool_executor import AuthorizedToolExecutor

class CatalogRuntimeRegistrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.ids=InMemoryIdentityStore(); self.ids.register(SecurityPrincipal('alice',PrincipalType.LOCAL_USER))
        self.cred=self.ids.issue_credential('alice'); self.ctx=self.ids.authenticate(self.cred)
        self.caps=CapabilitySet(); self.audit=InMemoryAuditTrail(); self.tool_perms=ToolPermissionSet()
        self.tool_registry=ToolRegistry()
        self.kernel=SecurityKernelAuthorizer(identities=self.ids,capabilities=self.caps,audit=self.audit,tool_permissions=self.tool_perms)
        self.orch=Orchestrator(authorizer=self.kernel,state=InMemoryStateStore(),events=EventBus())
        self.agents=AgentRegistry(); self.tools=ToolCatalogRegistry()

    async def test_registers_70_tools_and_80_agents(self):
        ntools=register_catalog_tools(self.tool_registry,self.tools)
        ids=register_catalog_agents(self.orch, tool_registry=self.tool_registry, authorizer=self.kernel, agent_registry=self.agents, tool_catalog=self.tools)
        self.assertEqual(ntools,70)
        self.assertEqual(len(ids),80)
        self.assertEqual(len(getattr(self.tool_registry, "_items")),70)

    async def test_skill_cannot_use_tool_outside_agent_manifest(self):
        register_catalog_tools(self.tool_registry,self.tools)
        agent_spec=self.agents.list_agents()[0]
        skill=self.agents.list_skills(agent_spec.agent_id)[0]
        # shell_executor exists globally but is not in this agent's manifest.
        untrusted_skill=replace(skill,allowed_tools=("shell_executor",))
        executor=AuthorizedToolExecutor(authorizer=self.kernel,registry=self.tool_registry)
        runtime=CatalogTaskAgent(
            agent_spec,agents=self.agents,tools=self.tools,executor=executor,
        )
        result=runtime._execute_skill(
            TaskRequest(agent_spec.supported_tasks[0],"authorized.example","alice"),
            untrusted_skill,
            {"target":"authorized.example","parameters":{}},
            auth_context=self.ctx,
        )
        self.assertEqual(result["status"],"blocked")
        self.assertEqual(
            result["errors"][0]["error"],
            "tool_not_allowed_by_agent_manifest",
        )

    async def test_active_external_tool_uses_provisioned_approval_resource_namespace(self):
        class CapturingExecutor:
            invocation = None
            def execute(self, invocation):
                self.invocation = invocation
                return {"tool_id": invocation.tool_id, "status": "unavailable", "executed": False}

        agent = self.agents.get_agent("agent.asset_discovery_agent")
        skill = self.agents.get_skill("skill.asset_discovery.network_asset_discovery")
        executor = CapturingExecutor()
        runtime = CatalogTaskAgent(
            agent, agents=self.agents, tools=self.tools, executor=executor,
        )
        result = runtime._execute_skill(
            TaskRequest(agent.supported_tasks[0], "authorized.example", "alice"),
            skill,
            {"target": "authorized.example", "parameters": {}},
            auth_context=self.ctx,
        )
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(executor.invocation.resource, "approved:authorized.example")
        self.assertEqual(executor.invocation.platform_resource, "authorized.example")

    async def test_evidence_tool_uses_distinct_local_and_platform_case_resources(self):
        class CapturingExecutor:
            invocation = None
            def execute(self, invocation):
                self.invocation = invocation
                return {"tool_id": invocation.tool_id, "status": "unavailable", "executed": False}

        skill = next(item for item in self.agents.list_skills() if "evidence_store" in item.allowed_tools)
        agent = self.agents.get_agent(skill.agent_id)
        executor = CapturingExecutor()
        runtime = CatalogTaskAgent(
            agent, agents=self.agents, tools=self.tools, executor=executor,
        )
        result = runtime._execute_skill(
            TaskRequest(agent.supported_tasks[0], "case-A", "alice"),
            skill,
            {"target": "case-A", "parameters": {"action": "list", "case_id": "case-A"}},
            auth_context=self.ctx,
        )
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(executor.invocation.resource, "approved:case:case-A")
        self.assertEqual(executor.invocation.platform_resource, "case:case-A")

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
        self.assertIn(
            'skill target must exactly match',
            result.output['result']['errors'][0]['reason'],
        )

    async def test_catalog_agent_executes_authorized_skill(self):
        register_catalog_tools(self.tool_registry,self.tools)
        register_catalog_agents(self.orch, tool_registry=self.tool_registry, authorizer=self.kernel, agent_registry=self.agents, tool_catalog=self.tools)
        skill=next(
            item for item in self.agents.list_skills()
            if "planner_engine" in item.allowed_tools
            and "planner_engine" in self.agents.get_agent(item.agent_id).allowed_tools
        )
        agent=self.agents.get_agent(skill.agent_id)
        # Exercise a bounded local planner whose handler is implemented.
        self.caps.grant(Capability('c1','alice','task.execute',f'task:{agent.supported_tasks[0]}:*',agent_id=agent.agent_id))
        tid=skill.allowed_tools[0]
        tool=self.tool_registry.get(tid).manifest
        self.tool_perms.grant(ToolPermission('p1',agent.agent_id,tid,'execute','*',True,tool.version,tool.handler_digest))
        res=await self.orch.submit(TaskRequest(agent.supported_tasks[0],'example.com','alice',{'skill_id':skill.skill_id,'input':{'target':'example.com','parameters':{}}}), auth_context=self.ctx)
        self.assertEqual(res.status.value,'succeeded')
        self.assertEqual(res.output['agent_id'],agent.agent_id)
        self.assertEqual(res.output['skill_id'],skill.skill_id)

if __name__=='__main__': unittest.main()
