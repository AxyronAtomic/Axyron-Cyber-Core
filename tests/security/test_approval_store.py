import sqlite3, unittest, time
from core.policy_engine.approval import ApprovalGate
from core.policy_engine.approval_store import InMemoryApprovalStore, SQLiteApprovalStore

class ApprovalStoreTests(unittest.TestCase):
    def test_memory_single_use_and_scope(self):
        gate=ApprovalGate(InMemoryApprovalStore()); req=gate.request("t1","alice","delete","production","critical")
        gate.decide(req.approval_id,"admin",True,"reviewed")
        with self.assertRaises(ValueError): gate.consume(req.approval_id,task_id="t2",principal_id="alice",action="delete",resource="production",approver_id="alice")
        req=gate.request("t1","alice","delete","production","critical"); gate.decide(req.approval_id,"admin",True,"reviewed")
        self.assertTrue(gate.consume(req.approval_id,task_id="t1",principal_id="alice",action="delete",resource="production",approver_id="alice").approved)
        with self.assertRaises(ValueError): gate.consume(req.approval_id,task_id="t1",principal_id="alice",action="delete",resource="production",approver_id="alice")
    def test_sqlite_single_use(self):
        db=sqlite3.connect(":memory:",check_same_thread=False); gate=ApprovalGate(SQLiteApprovalStore(db))
        req=gate.request("t1","alice","delete","production","critical"); gate.decide(req.approval_id,"admin",True,"reviewed")
        self.assertTrue(gate.consume(req.approval_id,task_id="t1",principal_id="alice",action="delete",resource="production",approver_id="alice").approved)
        with self.assertRaises(ValueError): gate.consume(req.approval_id,task_id="t1",principal_id="alice",action="delete",resource="production",approver_id="alice")
        db.close()
if __name__=="__main__": unittest.main()
