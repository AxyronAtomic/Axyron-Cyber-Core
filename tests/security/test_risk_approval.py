import unittest
from core.audit import InMemoryAuditTrail
from core.contracts import AgentManifest, TaskRequest
from core.identity import InMemoryIdentityStore, PrincipalType, SecurityPrincipal
from core.permissions import Capability, CapabilitySet
from core.policy_engine.approval import ApprovalGate
from core.policy_engine.approval_store_impl import InMemoryApprovalStore
from core.policy_engine.kernel import SecurityKernelAuthorizer
from core.policy_engine.risk import RiskClassifier, RiskLevel

class RiskApprovalTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.ids=InMemoryIdentityStore()
        self.ids.register(SecurityPrincipal("alice",PrincipalType.LOCAL_USER))
        self.ids.register(SecurityPrincipal("admin",PrincipalType.LOCAL_USER))
        self.caps=CapabilitySet(); self.audit=InMemoryAuditTrail(); self.approvals=ApprovalGate(InMemoryApprovalStore())

    async def test_high_risk_requires_approval(self):
        self.caps.grant(Capability("c1","alice","task.execute","task:scan:production"))
        cred=self.ids.issue_credential("alice"); ctx=self.ids.authenticate(cred)
        auth=SecurityKernelAuthorizer(identities=self.ids,capabilities=self.caps,audit=self.audit,approvals=self.approvals)
        auth.register_agent(AgentManifest(agent_id="scanner", name="Scanner", supported_task_types=frozenset({"scan"})))
        result=await auth.authorize(TaskRequest("scan","production","alice"),"scanner",auth_context=ctx)
        self.assertFalse(result.allowed); self.assertIn("Human approval required",result.reason)

    async def test_missing_approval_gate_fails_closed(self):
        self.caps.grant(Capability("c1","alice","task.execute","task:delete:production"))
        cred=self.ids.issue_credential("alice"); ctx=self.ids.authenticate(cred)
        auth=SecurityKernelAuthorizer(identities=self.ids,capabilities=self.caps,audit=self.audit)
        auth.register_agent(AgentManifest(agent_id="scanner", name="Scanner", supported_task_types=frozenset({"delete"})))
        result=await auth.authorize(TaskRequest("delete","production","alice"),"scanner",auth_context=ctx)
        self.assertFalse(result.allowed); self.assertEqual(result.reason,"human-approval-required")

    async def test_classifier_marks_delete_critical(self):
        assessment=RiskClassifier().classify("delete","credential:alice")
        self.assertEqual(assessment.level,RiskLevel.CRITICAL); self.assertTrue(assessment.approval_required)

    def test_expired_approval_is_denied(self):
        gate=ApprovalGate(InMemoryApprovalStore(), default_ttl_seconds=0.001)
        req=gate.request("t1","alice","delete","production","critical")
        import time; time.sleep(0.01)
        decision=gate.decide(req.approval_id,"admin",True,"reviewed")
        self.assertFalse(decision.approved)

    def test_scope_mismatch_is_denied(self):
        gate=ApprovalGate(InMemoryApprovalStore())
        req=gate.request("t1","alice","delete","production","critical")
        gate.decide(req.approval_id,"admin",True,"reviewed")
        with self.assertRaises(ValueError): gate.consume(req.approval_id,task_id="t2",principal_id="alice",
                                                        action="delete",resource="production",approver_id="alice")

    def test_self_approval_is_denied(self):
        gate=ApprovalGate(InMemoryApprovalStore())
        req=gate.request("t1","alice","delete","production","critical")
        gate.decide(req.approval_id,"alice",True,"self")
        with self.assertRaises(ValueError): gate.consume(req.approval_id,task_id="t1",principal_id="alice",
                                                        action="delete",resource="production",approver_id="alice")

    def test_approval_decision_scope_is_checked_before_consume(self):
        gate=ApprovalGate(InMemoryApprovalStore())
        req=gate.request("t1","alice","task.execute","task:delete:production","critical")
        gate.decide(req.approval_id,"admin",True,"reviewed")
        with self.assertRaises(ValueError):
            gate.consume(req.approval_id,task_id="t1",principal_id="alice",
                         action="task.execute",resource="task:delete:other",approver_id="admin")

    def test_decided_approval_does_not_hide_new_request(self):
        gate=ApprovalGate(InMemoryApprovalStore())
        first=gate.request("t1","alice","task.execute","task:delete:production","critical")
        gate.decide(first.approval_id,"admin",True,"reviewed")
        second=gate.request("t1","alice","task.execute","task:delete:production","critical")
        pending=gate.find_pending(task_id="t1",principal_id="alice",action="task.execute",resource="task:delete:production")
        self.assertIsNotNone(pending)
        self.assertEqual(pending.approval_id,second.approval_id)

class SQLiteApprovalUndecidedConsumeTests(unittest.TestCase):
    def test_consuming_undecided_approval_is_rejected_without_crashing(self):
        import sqlite3
        from core.policy_engine.approval_store_impl import SQLiteApprovalStore
        store = SQLiteApprovalStore(sqlite3.connect(":memory:"))
        gate = ApprovalGate(store)
        req = gate.request("t1", "alice", "delete", "production", "critical")
        self.assertIsNone(store.consume(
            req.approval_id, task_id="t1", principal_id="alice",
            action="delete", resource="production", approver_id="admin",
        ))


if __name__=="__main__": unittest.main()


class ApprovalConsumptionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.ids = InMemoryIdentityStore()
        self.ids.register(SecurityPrincipal("alice", PrincipalType.LOCAL_USER))
        self.ids.register(SecurityPrincipal("admin", PrincipalType.LOCAL_USER))
        self.caps = CapabilitySet()
        self.audit = InMemoryAuditTrail()
        self.store = InMemoryApprovalStore()
        self.gate = ApprovalGate(self.store, audit=self.audit)
        self.auth = SecurityKernelAuthorizer(
            identities=self.ids, capabilities=self.caps, audit=self.audit,
            risk=RiskClassifier(), approvals=self.gate,
        )
        self.manifest = AgentManifest("deleter", "Deleter", frozenset({"delete"}))
        self.auth.register_agent(self.manifest)
        self.alice_ctx = self.ids.authenticate(self.ids.issue_credential("alice"))
        self.task = TaskRequest("delete", "production", "alice", task_id="task-1")
        self.caps.grant(Capability("exec", "alice", "task.execute", "task:delete:production"))

    def _approved_request(self, decided_by="admin"):
        req = self.gate.request(
            "task-1", "alice", "task.execute", "task:delete:production", "critical",
        )
        self.caps.grant(Capability(
            f"approve-{req.approval_id}", decided_by, "task.approve",
            f"approval:{req.approval_id}",
        ))
        self.gate.decide(req.approval_id, decided_by, True, "reviewed")
        return req

    async def test_requester_with_approved_decision_is_authorized_once(self):
        req = self._approved_request()
        first = await self.auth.authorize(
            self.task, "deleter", auth_context=self.alice_ctx,
            approval_id=req.approval_id, agent_manifest=self.manifest,
        )
        self.assertTrue(first.allowed, first.reason)
        self.assertEqual(first.reason, "authorized-after-human-approval")
        replay = await self.auth.authorize(
            self.task, "deleter", auth_context=self.alice_ctx,
            approval_id=req.approval_id, agent_manifest=self.manifest,
        )
        self.assertFalse(replay.allowed)
        self.assertEqual(replay.reason, "approval-decision-missing")

    async def test_self_approval_is_denied(self):
        req = self._approved_request(decided_by="alice")
        decision = await self.auth.authorize(
            self.task, "deleter", auth_context=self.alice_ctx,
            approval_id=req.approval_id, agent_manifest=self.manifest,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "approver-must-differ-from-requester")

    async def test_approver_without_capability_is_denied(self):
        req = self.gate.request(
            "task-1", "alice", "task.execute", "task:delete:production", "critical",
        )
        self.gate.decide(req.approval_id, "admin", True, "reviewed")
        decision = await self.auth.authorize(
            self.task, "deleter", auth_context=self.alice_ctx,
            approval_id=req.approval_id, agent_manifest=self.manifest,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "approver-lacks-approval-capability")

    async def test_disabled_approver_is_denied(self):
        req = self._approved_request()
        self.ids.set_enabled("admin", False)
        decision = await self.auth.authorize(
            self.task, "deleter", auth_context=self.alice_ctx,
            approval_id=req.approval_id, agent_manifest=self.manifest,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "approval-approver-unknown-or-disabled")
