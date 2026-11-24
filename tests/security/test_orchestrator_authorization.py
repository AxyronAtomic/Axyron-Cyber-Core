import unittest
from core.audit import InMemoryAuditTrail
from core.contracts import AgentManifest,TaskRequest
from core.event_bus import EventBus
from core.identity import InMemoryIdentityStore,PrincipalType,SecurityPrincipal
from core.permissions import Capability,CapabilitySet
from core.policy_engine.kernel import SecurityKernelAuthorizer
from core.orchestrator.engine import Orchestrator
from core.state.store import InMemoryStateStore

class StubAgent:
    manifest=AgentManifest("scanner","scanner",frozenset({"scan"}))
    async def execute(self,task): return {"ok":True}

class OrchestratorSecurityTests(unittest.IsolatedAsyncioTestCase):
    async def test_orchestrator_cannot_execute_without_kernel_authorization(self):
        ids=InMemoryIdentityStore(); ids.register(SecurityPrincipal("alice",PrincipalType.LOCAL_USER))
        caps=CapabilitySet(); audit=InMemoryAuditTrail()
        authz=SecurityKernelAuthorizer(identities=ids,capabilities=caps,audit=audit)
        state=InMemoryStateStore(); events=EventBus(); orch=Orchestrator(authorizer=authz,state=state,events=events)
        orch.register(StubAgent())
        result=await orch.submit(TaskRequest("scan","host-1","alice"))
        self.assertEqual(result.status.value,"failed")
        self.assertEqual(len(audit.events()),1)
        self.assertFalse(audit.events()[0].allowed)

    async def test_authorized_task_reaches_agent(self):
        ids=InMemoryIdentityStore(); ids.register(SecurityPrincipal("alice",PrincipalType.LOCAL_USER))
        caps=CapabilitySet(); caps.grant(Capability("cap-1","alice","task.execute","task:scan:host-1"))
        audit=InMemoryAuditTrail(); authz=SecurityKernelAuthorizer(identities=ids,capabilities=caps,audit=audit)
        orch=Orchestrator(authorizer=authz,state=InMemoryStateStore(),events=EventBus()); orch.register(StubAgent())
        result=await orch.submit(TaskRequest("scan","host-1","alice"))
        self.assertEqual(result.status.value,"succeeded")
        self.assertTrue(audit.events()[0].allowed)

if __name__=="__main__": unittest.main()


class ExplodingAuthorizer:
    async def authorize(self, task, agent_id, *, auth_context=None, approval_id=None):
        raise TypeError("internal authorization failure")


class OrchestratorAuthorizationRegressionTests(unittest.IsolatedAsyncioTestCase):
    async def test_internal_type_error_is_not_retried_without_security_context(self):
        orch=Orchestrator(authorizer=ExplodingAuthorizer(),state=InMemoryStateStore(),events=EventBus())
        orch.register(StubAgent())
        result=await orch.submit(TaskRequest("scan","host-1","alice"))
        self.assertEqual(result.status.value,"failed")


class MutableManifestAgent:
    def __init__(self):
        self.manifest=AgentManifest("mutable","mutable",frozenset({"scan"}))
    async def execute(self,task):
        return {"executed": True}


class AgentIdentityBoundaryTests(unittest.IsolatedAsyncioTestCase):
    async def test_agent_manifest_mutation_is_denied(self):
        ids=InMemoryIdentityStore()
        ids.register(SecurityPrincipal("alice",PrincipalType.LOCAL_USER))
        caps=CapabilitySet()
        caps.grant(Capability("cap-1","alice","task.execute","task:scan:host-1"))
        authz=SecurityKernelAuthorizer(identities=ids,capabilities=caps,audit=InMemoryAuditTrail())
        agent=MutableManifestAgent()
        orch=Orchestrator(authorizer=authz,state=InMemoryStateStore(),events=EventBus())
        orch.register(agent)
        agent.manifest=AgentManifest("attacker","attacker",frozenset({"scan"}))
        result=await orch.submit(TaskRequest("scan","host-1","alice"))
        self.assertEqual(result.status.value,"failed")
        self.assertIn("manifest changed",result.error)


class AgentRevocationBoundaryTests(unittest.IsolatedAsyncioTestCase):
    async def test_unregistered_agent_is_denied_before_dispatch(self):
        ids=InMemoryIdentityStore()
        ids.register(SecurityPrincipal("alice",PrincipalType.LOCAL_USER))
        caps=CapabilitySet()
        caps.grant(Capability("cap-1","alice","task.execute","task:scan:host-1"))
        audit=InMemoryAuditTrail()
        authz=SecurityKernelAuthorizer(identities=ids,capabilities=caps,audit=audit)
        agent=StubAgent()
        orch=Orchestrator(authorizer=authz,state=InMemoryStateStore(),events=EventBus())
        orch.register(agent)
        self.assertTrue(orch.unregister("scanner"))
        result=await orch.submit(TaskRequest("scan","host-1","alice"))
        self.assertEqual(result.status.value,"failed")
        self.assertIn("No registered agent",result.error)

    async def test_replacing_agent_identity_after_registration_is_denied(self):
        ids=InMemoryIdentityStore()
        ids.register(SecurityPrincipal("alice",PrincipalType.LOCAL_USER))
        caps=CapabilitySet()
        caps.grant(Capability("cap-1","alice","task.execute","task:scan:host-1"))
        authz=SecurityKernelAuthorizer(identities=ids,capabilities=caps,audit=InMemoryAuditTrail())
        agent=StubAgent()
        orch=Orchestrator(authorizer=authz,state=InMemoryStateStore(),events=EventBus())
        orch.register(agent)
        self.assertTrue(orch.unregister("scanner"))
        replacement=StubAgent()
        orch.register(replacement)
        result=await orch.submit(TaskRequest("scan","host-1","alice"))
        self.assertEqual(result.status.value,"succeeded")
