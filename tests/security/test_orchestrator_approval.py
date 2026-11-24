import unittest
from core.audit import InMemoryAuditTrail
from core.contracts import AgentManifest, TaskRequest
from core.event_bus import EventBus
from core.identity import InMemoryIdentityStore, PrincipalType, SecurityPrincipal
from core.identity.models import AuthContext
from core.permissions import Capability, CapabilitySet
from core.policy_engine.approval import ApprovalGate
from core.policy_engine.approval_store_impl import InMemoryApprovalStore
from core.policy_engine.kernel import SecurityKernelAuthorizer
from core.policy_engine.risk import RiskClassifier
from core.orchestrator.engine import Orchestrator
from core.state.store import InMemoryStateStore

class StubAgent:
    manifest=AgentManifest("deleter","deleter",frozenset({"delete"}))
    async def execute(self,task): return {"deleted":True}

class ApprovalOrchestratorTests(unittest.IsolatedAsyncioTestCase):
    async def test_high_risk_task_stops_until_approved_by_authenticated_different_principal(self):
        ids=InMemoryIdentityStore()
        requester=SecurityPrincipal("alice",PrincipalType.LOCAL_USER)
        approver=SecurityPrincipal("admin",PrincipalType.LOCAL_USER)
        ids.register(requester); ids.register(approver)
        caps=CapabilitySet()
        caps.grant(Capability("exec","alice","task.execute","task:delete:production"))
        caps.grant(Capability("approve","admin","task.approve","task:delete:production"))
        audit=InMemoryAuditTrail()
        gate=ApprovalGate(InMemoryApprovalStore(),audit=audit)
        auth=SecurityKernelAuthorizer(identities=ids,capabilities=caps,audit=audit,
                                      risk=RiskClassifier(),approvals=gate)
        orch=Orchestrator(authorizer=auth,state=InMemoryStateStore(),events=EventBus())
        orch.register(StubAgent())
        task=TaskRequest("delete","production","alice")
        blocked=await orch.submit(task)
        self.assertEqual(blocked.status.value,"failed")
        req=gate.recover()[0]
        gate.decide(req.approval_id,"admin",True,"reviewed")
        approved=await orch.submit(task,auth_context=AuthContext.now(approver,"cred-admin"),
                                   approval_id=req.approval_id)
        self.assertEqual(approved.status.value,"succeeded")
        self.assertTrue(audit.verify())
        replay=await orch.submit(TaskRequest("delete","production","alice",task_id="replay-task"),
                                 auth_context=AuthContext.now(approver,"cred-admin"),
                                 approval_id=req.approval_id)
        self.assertEqual(replay.status.value,"failed")

if __name__=="__main__": unittest.main()
