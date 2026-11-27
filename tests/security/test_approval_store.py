import sqlite3
import threading
import unittest

from core.policy_engine.approval import ApprovalGate
from core.policy_engine.approval_store_impl import InMemoryApprovalStore, SQLiteApprovalStore


class ApprovalStoreTests(unittest.TestCase):
    def test_memory_single_use_and_scope(self):
        gate = ApprovalGate(InMemoryApprovalStore())
        req = gate.request("t1", "alice", "delete", "production", "critical")
        gate.decide(req.approval_id, "admin", True, "reviewed")

        with self.assertRaises(ValueError):
            gate.consume(
                req.approval_id,
                task_id="t2",
                principal_id="alice",
                action="delete",
                resource="production",
                approver_id="alice",
            )

        req = gate.request("t1", "alice", "delete", "production", "critical")
        gate.decide(req.approval_id, "admin", True, "reviewed")
        self.assertTrue(
            gate.consume(
                req.approval_id,
                task_id="t1",
                principal_id="alice",
                action="delete",
                resource="production",
                approver_id="bob",
            ).approved
        )

        with self.assertRaises(ValueError):
            gate.consume(
                req.approval_id,
                task_id="t1",
                principal_id="alice",
                action="delete",
                resource="production",
                approver_id="alice",
            )

    def test_sqlite_single_use(self):
        db = sqlite3.connect(":memory:", check_same_thread=False)
        gate = ApprovalGate(SQLiteApprovalStore(db))
        req = gate.request("t1", "alice", "delete", "production", "critical")
        gate.decide(req.approval_id, "admin", True, "reviewed")

        with self.assertRaises(ValueError):
            gate.consume(
                req.approval_id,
                task_id="t1",
                principal_id="alice",
                action="delete",
                resource="production",
                approver_id="alice",
            )
        self.assertTrue(
            gate.consume(
                req.approval_id,
                task_id="t1",
                principal_id="alice",
                action="delete",
                resource="production",
                approver_id="bob",
            ).approved
        )
        with self.assertRaises(ValueError):
            gate.consume(
                req.approval_id,
                task_id="t1",
                principal_id="alice",
                action="delete",
                resource="production",
                approver_id="bob",
            )
        db.close()

    def test_sqlite_concurrent_consume_is_single_winner(self):
        db = sqlite3.connect(":memory:", check_same_thread=False)
        gate = ApprovalGate(SQLiteApprovalStore(db))
        req = gate.request("t1", "alice", "delete", "production", "critical")
        gate.decide(req.approval_id, "admin", True, "reviewed")

        barrier = threading.Barrier(2)
        results = []
        errors = []

        def worker():
            try:
                barrier.wait()
                results.append(
                    gate.consume(
                        req.approval_id,
                        task_id="t1",
                        principal_id="alice",
                        action="delete",
                        resource="production",
                        approver_id="bob",
                    )
                )
            except Exception as exc:
                errors.append(exc)

        first = threading.Thread(target=worker)
        second = threading.Thread(target=worker)
        first.start()
        second.start()
        first.join()
        second.join()

        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], ValueError)
        self.assertEqual(sum(result is not None for result in results), 1)
        db.close()


if __name__ == "__main__":
    unittest.main()
