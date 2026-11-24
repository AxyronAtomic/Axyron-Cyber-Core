import sqlite3, unittest
from core.audit import InMemoryAuditTrail
from core.policy_engine.approval import ApprovalGate
from core.policy_engine.approval_store_impl import SQLiteApprovalStore

class ApprovalLifecycleTests(unittest.TestCase):
    def test_recovery_returns_only_pending_unexpired(self):
        db=sqlite3.connect(":memory:",check_same_thread=False); store=SQLiteApprovalStore(db)
        audit=InMemoryAuditTrail(); gate=ApprovalGate(store,audit=audit)
        req=gate.request("t1","alice","delete","production","critical")
        self.assertEqual(len(gate.recover()),1)
        gate.decide(req.approval_id,"admin",True,"reviewed")
        self.assertEqual(gate.recover(),())
        events=getattr(audit,"_events",())
        self.assertTrue(any(getattr(e,"event","")=="requested" for e in events))
        self.assertTrue(any(getattr(e,"event","")=="approved" for e in events))
        db.close()

if __name__=="__main__": unittest.main()
