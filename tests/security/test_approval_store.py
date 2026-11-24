import sqlite3, unittest
from datetime import datetime, timezone, timedelta
from core.policy_engine.approval import ApprovalGate
from core.policy_engine.approval_store import InMemoryApprovalStore, SQLiteApprovalStore

class ApprovalStoreTests(unittest.TestCase):
    def _request(self):
        return ApprovalGate().request("t1","alice","task.execute","task:delete:production","critical")
    def test_memory_roundtrip_and_single_consume(self):
        gate=ApprovalGate(); req=self._request(); store=InMemoryApprovalStore(); store.put_request(req)
        decision=gate.decide(req.approval_id,"admin",True,"reviewed"); store.put_decision(decision)
        self.assertEqual(store.get_request(req.approval_id),req)
        self.assertIsNotNone(store.consume(req.approval_id))
        self.assertIsNone(store.consume(req.approval_id))
    def test_sqlite_roundtrip_and_single_consume(self):
        db=sqlite3.connect(":memory:", check_same_thread=False); store=SQLiteApprovalStore(db)
        gate=ApprovalGate(); req=self._request(); store.put_request(req)
        decision=gate.decide(req.approval_id,"admin",True,"reviewed"); store.put_decision(decision)
        loaded=store.get_decision(req.approval_id)
        self.assertIsNotNone(loaded); self.assertEqual(loaded.task_id,"t1")
        self.assertIsNotNone(store.consume(req.approval_id))
        self.assertIsNone(store.consume(req.approval_id))
        db.close()

if __name__=="__main__": unittest.main()
