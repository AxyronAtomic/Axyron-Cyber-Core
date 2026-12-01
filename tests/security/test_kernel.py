import unittest
from datetime import datetime,timedelta,timezone
from core.audit import InMemoryAuditTrail
from core.contracts import TaskRequest
from core.identity import AuthContext, InMemoryIdentityStore, PrincipalType, SecurityPrincipal
from core.permissions import Capability,CapabilitySet
from core.policy_engine.kernel import SecurityKernelAuthorizer
from core.policy_engine.risk import RiskClassifier, RiskAssessment, RiskLevel
from core.agent_runtime.trust import AgentTrustRecord, InMemoryAgentTrustRegistry, manifest_digest
from core.contracts import AgentManifest


class _LowRisk(RiskClassifier):
    def classify(self, action: str, resource: str):
        return RiskAssessment(RiskLevel.LOW, (), False)


class SecurityKernelTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.ids=InMemoryIdentityStore(); self.ids.register(SecurityPrincipal("alice",PrincipalType.LOCAL_USER)); self.cred=self.ids.issue_credential("alice"); self.ctx=self.ids.authenticate(self.cred); self.caps=CapabilitySet(); self.audit=InMemoryAuditTrail(); self.trust=InMemoryAgentTrustRegistry(); manifest=AgentManifest("scanner","scanner",frozenset({"scan"})); self.trust.register(AgentTrustRecord("scanner",manifest_digest(manifest),"test")); self.authz=SecurityKernelAuthorizer(identities=self.ids,capabilities=self.caps,audit=self.audit,agent_trust=self.trust,risk=_LowRisk()); self.task=TaskRequest("scan","host-1","alice")
    async def test_default_deny_and_audit(self):
        r=await self.authz.authorize(self.task,"scanner",auth_context=self.ctx); self.assertFalse(r.allowed); self.assertEqual(r.reason,"missing-or-invalid-capability"); self.assertFalse(self.audit.events()[0].allowed); self.assertTrue(self.audit.verify())
    async def test_explicit_capability_allows_exact_scope(self):
        self.caps.grant(Capability("cap-1","alice","task.execute","task:scan:host-1")); r=await self.authz.authorize(self.task,"scanner",auth_context=self.ctx); self.assertTrue(r.allowed); self.assertEqual(r.reason,"authorized")
    async def test_scope_mismatch_denied(self):
        self.caps.grant(Capability("cap-1","alice","task.execute","task:scan:host-2")); self.assertFalse((await self.authz.authorize(self.task,"scanner",auth_context=self.ctx)).allowed)
    async def test_expired_capability_denied(self):
        self.caps.grant(Capability("cap-1","alice","task.execute","task:scan:host-1",datetime.now(timezone.utc)-timedelta(seconds=1))); self.assertFalse((await self.authz.authorize(self.task,"scanner",auth_context=self.ctx)).allowed)
    async def test_unknown_principal_denied(self):
        self.assertFalse((await self.authz.authorize(TaskRequest("scan","host-1","ghost"),"scanner",auth_context=self.ctx)).allowed)
    async def test_revoked_capability_denied(self):
        self.caps.grant(Capability("cap-1","alice","task.execute","task:scan:host-1")); self.caps.revoke("cap-1"); self.assertFalse((await self.authz.authorize(self.task,"scanner",auth_context=self.ctx)).allowed)

    async def test_dispatch_revalidation_denies_revoked_capability(self):
        self.caps.grant(Capability("cap-1","alice","task.execute","task:scan:host-1"))
        first=await self.authz.authorize(self.task,"scanner",auth_context=self.ctx)
        self.assertTrue(first.allowed)
        self.caps.revoke("cap-1")
        second=await self.authz.revalidate(self.task,"scanner",auth_context=self.ctx)
        self.assertFalse(second.allowed)
        self.assertEqual(second.reason,"capability-revoked-or-expired-before-dispatch")
if __name__=="__main__": unittest.main()


class AuthContextBoundaryTests(unittest.IsolatedAsyncioTestCase):
    async def test_forged_approver_context_is_denied(self):
        ids=InMemoryIdentityStore()
        ids.register(SecurityPrincipal("alice",PrincipalType.LOCAL_USER))
        ids.register(SecurityPrincipal("admin",PrincipalType.LOCAL_USER))
        caps=CapabilitySet()
        caps.grant(Capability("exec","alice","task.execute","task:delete:production"))
        caps.grant(Capability("approve","admin","task.approve","approval:approval-1"))
        audit=InMemoryAuditTrail()
        from core.policy_engine.approval import ApprovalGate
        from core.policy_engine.approval_store_impl import InMemoryApprovalStore
        gate=ApprovalGate(InMemoryApprovalStore())
        trust = InMemoryAgentTrustRegistry()
        manifest = AgentManifest("scanner", "scanner", frozenset({"delete"}))
        trust.register(AgentTrustRecord("scanner", manifest_digest(manifest), "test"))
        authz=SecurityKernelAuthorizer(identities=ids,capabilities=caps,audit=audit,approvals=gate,agent_trust=trust)
        task=TaskRequest("delete","production","alice",task_id="task-1")
        req=gate.request("task-1","alice","task.execute","task:delete:production","critical")
        gate.decide(req.approval_id,"admin",True,"reviewed")
        forged=AuthContext.now(ids.get("admin"),"forged-credential-id")
        result=await authz.authorize(task,"scanner",auth_context=forged,approval_id=req.approval_id,agent_manifest=manifest)
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason,"live-authenticated-context-required")


class AdditionalKernelBoundaryTests(unittest.IsolatedAsyncioTestCase):
    async def test_mismatched_agent_manifest_is_denied_and_audited(self):
        identities = InMemoryIdentityStore()
        identities.register(SecurityPrincipal("alice", PrincipalType.LOCAL_USER))
        capabilities = CapabilitySet()
        capabilities.grant(Capability(
            "cap-1", "alice", "task.execute", "task:scan:host-1"
        ))
        audit = InMemoryAuditTrail()
        trust = InMemoryAgentTrustRegistry()
        trusted = AgentManifest("scanner", "Scanner", frozenset({"scan"}))
        trust.register(AgentTrustRecord("scanner", manifest_digest(trusted), "test"))
        authorizer = SecurityKernelAuthorizer(
            identities=identities, capabilities=capabilities,
            audit=audit, agent_trust=trust,
        )
        task = TaskRequest("scan", "host-1", "alice")
        forged = AgentManifest("scanner", "Scanner", frozenset({"scan", "delete"}))
        cred = identities.issue_credential("alice"); ctx = identities.authenticate(cred)
        decision = await authorizer.authorize(task, "scanner", agent_manifest=forged, auth_context=ctx)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "agent-manifest-integrity-failed")
        self.assertFalse(audit.events()[-1].allowed)
        self.assertTrue(audit.verify())

    async def test_adjacent_resource_capability_does_not_authorize_requested_target(self):
        identities = InMemoryIdentityStore()
        identities.register(SecurityPrincipal("alice", PrincipalType.LOCAL_USER))
        capabilities = CapabilitySet()
        capabilities.grant(Capability(
            "cap-1", "alice", "task.execute", "task:scan:host-2"
        ))
        audit = InMemoryAuditTrail()
        trust = InMemoryAgentTrustRegistry()
        manifest = AgentManifest("scanner", "Scanner", frozenset({"scan"}))
        trust.register(AgentTrustRecord("scanner", manifest_digest(manifest), "test"))
        authorizer = SecurityKernelAuthorizer(
            identities=identities, capabilities=capabilities,
            audit=audit, agent_trust=trust,
        )
        cred = identities.issue_credential("alice"); ctx = identities.authenticate(cred)
        decision = await authorizer.authorize(
            TaskRequest("scan", "host-1", "alice"), "scanner", agent_manifest=manifest, auth_context=ctx
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "missing-or-invalid-capability")
        self.assertEqual(audit.events()[-1].resource, "task:scan:host-1")
        self.assertTrue(audit.verify())


class CapabilityWildcardKernelTests(unittest.IsolatedAsyncioTestCase):
    async def test_task_type_wildcard_authorizes_concrete_target_only(self):
        ids = InMemoryIdentityStore()
        ids.register(SecurityPrincipal("alice", PrincipalType.LOCAL_USER))
        caps = CapabilitySet()
        caps.grant(Capability("cap-1", "alice", "task.execute", "task:scan:*"))
        audit = InMemoryAuditTrail()
        trust = InMemoryAgentTrustRegistry()
        manifest = AgentManifest("scanner", "Scanner", frozenset({"scan"}))
        trust.register(AgentTrustRecord("scanner", manifest_digest(manifest), "test"))
        authorizer = SecurityKernelAuthorizer(
            identities=ids, capabilities=caps, audit=audit, agent_trust=trust,
            risk=_LowRisk(),
        )
        cred = ids.issue_credential("alice")
        ctx = ids.authenticate(cred)
        allowed = await authorizer.authorize(
            TaskRequest("scan", "host-1", "alice"), "scanner",
            agent_manifest=manifest, auth_context=ctx,
        )
        self.assertTrue(allowed.allowed)
        denied = await authorizer.authorize(
            TaskRequest("delete", "host-1", "alice"), "scanner",
            agent_manifest=manifest, auth_context=ctx,
        )
        self.assertFalse(denied.allowed)

    async def test_bare_wildcard_is_never_honoured(self):
        ids = InMemoryIdentityStore()
        ids.register(SecurityPrincipal("alice", PrincipalType.LOCAL_USER))
        caps = CapabilitySet()
        caps.grant(Capability("cap-1", "alice", "task.execute", "*"))
        audit = InMemoryAuditTrail()
        trust = InMemoryAgentTrustRegistry()
        manifest = AgentManifest("scanner", "Scanner", frozenset({"scan"}))
        trust.register(AgentTrustRecord("scanner", manifest_digest(manifest), "test"))
        authorizer = SecurityKernelAuthorizer(
            identities=ids, capabilities=caps, audit=audit, agent_trust=trust,
            risk=_LowRisk(),
        )
        ctx = ids.authenticate(ids.issue_credential("alice"))
        decision = await authorizer.authorize(
            TaskRequest("scan", "host-1", "alice"), "scanner",
            agent_manifest=manifest, auth_context=ctx,
        )
        self.assertFalse(decision.allowed)


class ToolApprovalBoundaryTests(unittest.TestCase):
    def test_tool_approval_is_exact_scoped_and_single_use(self):
        from core.permissions.tool import ToolPermission, ToolPermissionSet
        from core.policy_engine.approval import ApprovalGate
        from core.policy_engine.approval_store_impl import InMemoryApprovalStore

        identities = InMemoryIdentityStore()
        identities.register(SecurityPrincipal("alice", PrincipalType.LOCAL_USER))
        identities.register(SecurityPrincipal("admin", PrincipalType.LOCAL_USER))
        capabilities = CapabilitySet()
        capabilities.grant(Capability(
            "approve-tool",
            "admin",
            "task.approve",
            "tool:code_writer:file:example:config",
        ))
        tool_permissions = ToolPermissionSet()
        tool_permissions.grant(ToolPermission(
            "tool-permission",
            "scanner",
            "code_writer",
            "execute",
            "file:example:config",
        ))
        audit = InMemoryAuditTrail()
        trust = InMemoryAgentTrustRegistry()
        manifest = AgentManifest(
            "scanner", "Scanner", frozenset({"tool.invoke"})
        )
        trust.register(
            AgentTrustRecord(
                "scanner", manifest_digest(manifest), "test"
            )
        )
        gate = ApprovalGate(InMemoryApprovalStore())
        authorizer = SecurityKernelAuthorizer(
            identities=identities,
            capabilities=capabilities,
            audit=audit,
            approvals=gate,
            agent_trust=trust,
            tool_permissions=tool_permissions,
        )
        ctx = identities.authenticate(identities.issue_credential("alice"))

        pending = authorizer.authorize_tool(
            agent_id="scanner",
            agent_manifest=manifest,
            tool_id="code_writer",
            action="execute",
            resource="file:example:config",
            principal_id="alice",
            auth_context=ctx,
            task_id="task-tool-1",
            approval_required=True,
        )
        self.assertFalse(pending.allowed)
        self.assertIn("Human approval required:", pending.reason)
        approval_id = pending.reason.rsplit(": ", 1)[-1]

        gate.decide(approval_id, "admin", True, "reviewed exact file scope")
        approved = authorizer.authorize_tool(
            agent_id="scanner",
            agent_manifest=manifest,
            tool_id="code_writer",
            action="execute",
            resource="file:example:config",
            principal_id="alice",
            auth_context=ctx,
            task_id="task-tool-1",
            approval_id=approval_id,
            approval_required=True,
        )
        self.assertTrue(approved.allowed)
        self.assertEqual(approved.reason, "authorized-after-human-approval")

        replay = authorizer.authorize_tool(
            agent_id="scanner",
            agent_manifest=manifest,
            tool_id="code_writer",
            action="execute",
            resource="file:example:config",
            principal_id="alice",
            auth_context=ctx,
            task_id="task-tool-1",
            approval_id=approval_id,
            approval_required=True,
        )
        self.assertFalse(replay.allowed)
        self.assertIn(replay.reason, {"approval-decision-missing", "approval denied, expired, out of scope, self-approved, or replayed"})
