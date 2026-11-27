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

if __name__=="__main__": unittest.main()
