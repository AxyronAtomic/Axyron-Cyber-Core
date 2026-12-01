import unittest
from core.audit import InMemoryAuditTrail
from core.contracts import AgentManifest,TaskRequest
from core.event_bus import EventBus
from core.identity import InMemoryIdentityStore,PrincipalType,SecurityPrincipal
from core.permissions import Capability,CapabilitySet
from core.policy_engine.kernel import SecurityKernelAuthorizer
from core.agent_runtime.lifecycle import AgentResourceBudget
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
        self.assertGreaterEqual(len(audit.events()), 1)
        self.assertFalse(audit.events()[-1].allowed)

    async def test_authorized_task_reaches_agent(self):
        ids=InMemoryIdentityStore(); ids.register(SecurityPrincipal("alice",PrincipalType.LOCAL_USER))
        caps=CapabilitySet(); caps.grant(Capability("cap-1","alice","task.execute","task:scan:host-1"))
        audit=InMemoryAuditTrail(); authz=SecurityKernelAuthorizer(identities=ids,capabilities=caps,audit=audit)
        orch=Orchestrator(authorizer=authz,state=InMemoryStateStore(),events=EventBus()); orch.register(StubAgent())
        cred=ids.issue_credential("alice"); ctx=ids.authenticate(cred)
        result=await orch.submit(TaskRequest("scan","host-1","alice"), auth_context=ctx)
        self.assertEqual(result.status.value,"succeeded")
        self.assertTrue(any(e.allowed for e in audit.events()))

if __name__=="__main__": unittest.main()


class ExplodingAuthorizer:
    async def authorize(self, task, agent_id, *, auth_context=None, approval_id=None):
        raise TypeError("internal authorization failure")


class LegacyAuthorizer:
    async def authorize(self, task, agent_id):
        from core.policy_engine.decision import PolicyDecision
        return PolicyDecision(True, "legacy authorizer without security context")


class OrchestratorAuthorizationRegressionTests(unittest.IsolatedAsyncioTestCase):
    async def test_internal_type_error_is_not_retried_without_security_context(self):
        orch=Orchestrator(authorizer=ExplodingAuthorizer(),state=InMemoryStateStore(),events=EventBus())
        orch.register(StubAgent())
        result=await orch.submit(TaskRequest("scan","host-1","alice"))
        self.assertEqual(result.status.value,"failed")

    async def test_authorizer_without_security_context_is_not_called_unsafely(self):
        orch=Orchestrator(authorizer=LegacyAuthorizer(),state=InMemoryStateStore(),events=EventBus())
        agent=StubAgent()
        orch.register(agent)
        result=await orch.submit(TaskRequest("scan","host-1","alice"))
        self.assertEqual(result.status.value,"failed")


class ExecutionBudgetAgent:
    manifest=AgentManifest("budget","budget",frozenset({"scan"}))
    def __init__(self): self.calls=0
    async def execute(self,task):
        self.calls+=1
        return {"ok":True}


class ExecutionBudgetRegressionTests(unittest.IsolatedAsyncioTestCase):
    async def test_exhausted_budget_persists_failed_not_ghost_running(self):
        from core.policy_engine.decision import PolicyDecision
        class AllowAll:
            async def authorize(self, task, agent_id, **kwargs):
                return PolicyDecision(True, "test")
            async def revalidate(self, task, agent_id, **kwargs):
                return PolicyDecision(True, "test")
            def validate_auth_context(self, context, principal_id):
                return True
        state=InMemoryStateStore()
        orch=Orchestrator(
            authorizer=AllowAll(),state=state,events=EventBus(),
            agent_resource_budget=AgentResourceBudget(max_executions=1),
        )
        agent=ExecutionBudgetAgent()
        orch.register(agent)
        first=await orch.submit(TaskRequest("scan","host-1","alice"))
        self.assertEqual(first.status.value,"succeeded")
        second=await orch.submit(TaskRequest("scan","host-2","alice"))
        self.assertEqual(second.status.value,"failed")
        stored=await state.get(second.task_id)
        self.assertEqual(stored.status.value,"failed")
        self.assertEqual(agent.calls,1)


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


class StructuredAgentOutcomeTests(unittest.IsolatedAsyncioTestCase):
    async def test_non_success_agent_outputs_are_not_task_success(self):
        from core.policy_engine.decision import PolicyDecision

        class AllowAll:
            async def authorize(self, task, agent_id, **kwargs):
                return PolicyDecision(True, "test-authorized")
            async def revalidate(self, task, agent_id, **kwargs):
                return PolicyDecision(True, "test-authorized")
            def validate_auth_context(self, context, principal_id):
                return True

        for agent_status in ("unavailable", "partial", "planned", "blocked", "error"):
            with self.subTest(agent_status=agent_status):
                class StatusAgent:
                    manifest = AgentManifest(
                        f"status-agent-{agent_status}", "Status Agent",
                        frozenset({"scan"}),
                    )
                    async def execute(self, task):
                        return {
                            "status": agent_status,
                            "reason": "non-success-test-result",
                            "executed": False,
                        }

                state = InMemoryStateStore()
                orch = Orchestrator(authorizer=AllowAll(), state=state, events=EventBus())
                orch.register(StatusAgent())
                result = await orch.submit(TaskRequest("scan", "host-1", "alice"))

                self.assertEqual(result.status.value, "failed")
                self.assertEqual(result.output["status"], agent_status)
                self.assertIn(f"status={agent_status}", result.error)
                stored = await state.get(result.task_id)
                self.assertEqual(stored.status.value, "failed")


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
        replacement.manifest=AgentManifest("scanner","scanner",frozenset({"scan","delete"}))
        with self.assertRaisesRegex(ValueError, "duplicate agent id|already registered"):
            orch.register(replacement)


class VulnerabilityTaskAgent:
    manifest = AgentManifest(
        "vulnerability-scanner", "Vulnerability Scanner",
        frozenset({"vulnerability.assessment.scan"}),
    )
    def __init__(self):
        self.calls = 0
    async def execute(self, task):
        self.calls += 1
        return {"accepted": True}


class VulnerabilityTaskIdentityBoundaryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.identities = InMemoryIdentityStore()
        self.identities.register(SecurityPrincipal("alice", PrincipalType.LOCAL_USER))
        self.credential = self.identities.issue_credential("alice")
        self.context = self.identities.authenticate(self.credential)
        self.capabilities = CapabilitySet()
        self.capabilities.grant(Capability(
            "vuln-scan-cap", "alice", "task.execute",
            "task:vulnerability.assessment.scan:assessment-1",
            agent_id="vulnerability-scanner",
        ))
        self.audit = InMemoryAuditTrail()
        self.kernel = SecurityKernelAuthorizer(
            identities=self.identities, capabilities=self.capabilities,
            audit=self.audit,
        )
        self.agent = VulnerabilityTaskAgent()
        self.orchestrator = Orchestrator(
            authorizer=self.kernel, state=InMemoryStateStore(), events=EventBus(),
        )
        self.orchestrator.register(self.agent)
        self.task = TaskRequest(
            "vulnerability.assessment.scan", "assessment-1", "alice",
            {"assets": ["app.internal"]},
        )

    async def test_vulnerability_scan_requires_live_context_before_authorization(self):
        result = await self.orchestrator.submit(self.task)
        self.assertEqual(result.status.value, "failed")
        self.assertEqual(self.agent.calls, 0)

    async def test_live_context_is_bound_to_principal_and_allows_scoped_task(self):
        result = await self.orchestrator.submit(self.task, auth_context=self.context)
        self.assertEqual(result.status.value, "succeeded")
        self.assertEqual(self.agent.calls, 1)
        self.assertTrue(self.audit.verify())

    async def test_revoked_credential_is_rejected_at_dispatch_revalidation(self):
        identities = self.identities
        credential = self.credential

        class RevokingKernel(SecurityKernelAuthorizer):
            async def authorize(inner, *args, **kwargs):
                decision = await super(RevokingKernel, inner).authorize(*args, **kwargs)
                identities.revoke_credential(credential)
                return decision

        kernel = RevokingKernel(
            identities=self.identities, capabilities=self.capabilities,
            audit=self.audit,
        )
        agent = VulnerabilityTaskAgent()
        orchestrator = Orchestrator(
            authorizer=kernel, state=InMemoryStateStore(), events=EventBus(),
        )
        orchestrator.register(agent)
        result = await orchestrator.submit(self.task, auth_context=self.context)
        self.assertEqual(result.status.value, "failed")
        self.assertEqual(agent.calls, 0)
        self.assertIn("authenticated-context-revoked-before-dispatch", result.error)
        self.assertTrue(self.audit.verify())
