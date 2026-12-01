import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from core.memory.store import SQLiteOperationalMemoryStore
from core.memory.tool import AuthorizedMemoryManagerTool
from core.audit.trail import InMemoryAuditTrail


def invocation(principal_id="alice", task_id="task-A"):
    principal = SimpleNamespace(principal_id=principal_id)
    auth_context = SimpleNamespace(principal=principal)
    return SimpleNamespace(auth_context=auth_context, task_id=task_id)


class AuthorizedMemoryManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = SQLiteOperationalMemoryStore(Path(self.temp.name) / "memory.sqlite3")
        self.audit = InMemoryAuditTrail()
        self.tool = AuthorizedMemoryManagerTool(self.store, self.audit)
        asyncio.run(self.store.append(
            case_id="case-A", task_id="task-A", principal_id="alice",
            source="incident-note", content="needle alice api_key=supersecret",
        ))
        asyncio.run(self.store.append(
            case_id="case-A", task_id="task-A", principal_id="bob",
            source="incident-note", content="needle bob private",
        ))
        asyncio.run(self.store.append(
            case_id="case-A", task_id="task-B", principal_id="alice",
            source="incident-note", content="needle alice other-task",
        ))

    def tearDown(self):
        asyncio.run(self.store.close())
        self.temp.cleanup()

    def test_search_derives_principal_and_current_task_from_invocation(self):
        result = self.tool.execute_authorized(invocation(), {
            "action": "search", "query": "needle",
        })
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["records"][0]["task_id"], "task-A")
        self.assertIn("alice", result["records"][0]["content"])
        self.assertNotIn("bob", result["records"][0]["content"])
        self.assertNotIn("supersecret", result["records"][0]["content"])
        self.assertIn("[REDACTED]", result["records"][0]["content"])

    def test_case_search_remains_principal_scoped(self):
        result = self.tool.execute_authorized(invocation(), {
            "action": "search", "query": "needle", "case_id": "case-A",
        })
        self.assertEqual(result["count"], 2)
        self.assertTrue(all(item["content"].startswith("needle alice") for item in result["records"]))

    def test_caller_cannot_supply_principal_or_database_path(self):
        with self.assertRaisesRegex(ValueError, "unsupported memory-manager arguments"):
            self.tool.execute_authorized(invocation(), {
                "action": "search", "query": "needle",
                "principal_id": "bob", "db_path": "/tmp/other.sqlite3",
            })

    def test_stats_are_scoped_to_authenticated_principal(self):
        result = self.tool.execute_authorized(invocation(), {"action": "stats"})
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["count"], 2)

    def test_memory_integrity_failure_blocks_search(self):
        self.store._db.execute(
            "UPDATE operational_memory SET content=? WHERE principal_id=? AND task_id=?",
            ("tampered", "alice", "task-A"),
        )
        result = self.tool.execute_authorized(invocation(), {
            "action": "search", "query": "needle",
        })
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["reason"], "operational-memory-integrity-check-failed")

    def test_memory_access_is_audited_before_returning_records(self):
        result = self.tool.execute_authorized(invocation(), {
            "action": "search", "query": "needle",
        })
        self.assertEqual(result["status"], "ok")
        events = self.audit.events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "memory.operation.requested")
        self.assertEqual(events[0].action, "memory.search")
        self.assertEqual(events[0].principal_id, "alice")

    def test_audit_failure_aborts_memory_read(self):
        class FailingAudit:
            def append(self, _event):
                raise RuntimeError("audit unavailable")

        tool = AuthorizedMemoryManagerTool(self.store, FailingAudit())
        with self.assertRaisesRegex(RuntimeError, "audit unavailable"):
            tool.execute_authorized(invocation(), {
                "action": "search", "query": "needle",
            })

    def test_direct_invocation_is_denied(self):
        with self.assertRaisesRegex(PermissionError, "AuthorizedToolExecutor"):
            self.tool({"action": "search", "query": "needle"})


if __name__ == "__main__":
    unittest.main()
