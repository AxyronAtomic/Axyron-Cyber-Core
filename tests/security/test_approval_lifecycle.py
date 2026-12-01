import sqlite3, unittest
from core.audit import InMemoryAuditTrail
from core.policy_engine.approval import ApprovalGate
from core.policy_engine.approval_store_impl import SQLiteApprovalStore

class ApprovalLifecycleTests(unittest.TestCase):

    def test_decision_requires_boolean_and_finite_ttl(self):
        db=sqlite3.connect(":memory:",check_same_thread=False); gate=ApprovalGate(SQLiteApprovalStore(db))
        req=gate.request("t1","alice","delete","production","critical")
        with self.assertRaises(TypeError):
            gate.decide(req.approval_id,"admin","false","must not coerce strings")
        with self.assertRaises(ValueError):
            ApprovalGate(SQLiteApprovalStore(sqlite3.connect(":memory:")), default_ttl_seconds=float("nan"))
        with self.assertRaises(ValueError):
            gate.request("t2","alice","delete","production","critical",ttl_seconds=float("inf"))
        gate.decide(req.approval_id,"admin",True,"valid boolean")
        db.close()

    def test_recovery_returns_only_pending_unexpired(self):
        db=sqlite3.connect(":memory:",check_same_thread=False); store=SQLiteApprovalStore(db)
        audit=InMemoryAuditTrail(); gate=ApprovalGate(store,audit=audit)
        req=gate.request("t1","alice","delete","production","critical")
        self.assertEqual(len(gate.recover()),1)
        gate.decide(req.approval_id,"admin",True,"reviewed")
        self.assertEqual(gate.recover(),())
        events = audit.events()
        self.assertTrue(any(e.event_type == "approval.requested" for e in events))
        self.assertTrue(any(e.event_type == "approval.approved" for e in events))
        db.close()

if __name__=="__main__": unittest.main()
