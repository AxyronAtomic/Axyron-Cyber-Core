import tempfile
import unittest
from pathlib import Path

from core.policy_engine.approval import ApprovalGate
from core.state.sqlite_store import SQLiteStateStore


class SQLiteStateApprovalTests(unittest.IsolatedAsyncioTestCase):
    async def test_approval_store_shares_state_database_and_survives_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.db"
            state = SQLiteStateStore(path)
            gate = ApprovalGate(state.approval_store())
            request = gate.request("task-1", "alice", "delete", "production", "critical")
            gate.decide(request.approval_id, "admin", True, "reviewed")

            state.close()

            reopened = SQLiteStateStore(path)
            recovered = reopened.approval_store().get_decision(request.approval_id)
            self.assertIsNotNone(recovered)
            self.assertTrue(recovered.approved)
            reopened.close()

    async def test_approval_schema_is_part_of_state_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.db"
            state = SQLiteStateStore(path)
            row = state._connection.execute(
                "SELECT value FROM metadata WHERE key='schema_version'"
            ).fetchone()
            table = state._connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='approvals'"
            ).fetchone()
            self.assertEqual(row, ("4",))
            self.assertEqual(table, ("approvals",))
            state.close()


if __name__ == "__main__":
    unittest.main()
