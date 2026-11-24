import sqlite3, unittest
from core.policy_engine.approval import ApprovalGate
from core.policy_engine.approval_store import InMemoryApprovalStore, SQLiteApprovalStore

class ApprovalStoreTests(unittest.TestCase):
    def _roundtrip(self, store):
        gate=ApprovalGate(store=store)
        req=gate.request("t1","alice","task.execute","task:delete:production","critical")
        decision=gate.decide(req.approval_id,"admin",True,"reviewed")
        self.assertEqual(store.get_request(req.approval_id),req)
        self.assertEqual(store.get_decision(req.approval_id),decision)
        consumed=gate.consume(req.approval_id,task_id="t1",principal_id="alice",
                              action="task.execute",resource="task:delete:production",approver_id="alice")
        self.assertEqual(consumed,decision)
        self.assertIsNone(store.get_decision(req.approval_id))
    def test_memory_roundtrip(self): self._roundtrip(InMemoryApprovalStore())
    def test_sqlite_roundtrip(self):
        db=sqlite3.connect(":memory:",check_same_thread=False)
        self._roundtrip(SQLiteApprovalStore(db)); db.close()

if __name__=="__main__": unittest.main()
