import base64
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from core.audit.trail import InMemoryAuditTrail
from core.evidence.sqlite_store import SQLiteEvidenceStore
from core.evidence.tool import AuthorizedEvidenceTool


def invocation(principal="alice", task="task-1", enabled=True):
    principal_obj = SimpleNamespace(principal_id=principal, enabled=enabled)
    context = SimpleNamespace(principal=principal_obj)
    return SimpleNamespace(auth_context=context, principal_id=principal, task_id=task)


class AuthorizedEvidenceToolTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = SQLiteEvidenceStore(Path(self.temp.name) / "evidence.sqlite3")
        self.audit = InMemoryAuditTrail()
        self.tool = AuthorizedEvidenceTool(self.store, self.audit)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_store_get_and_list_are_bound_to_principal_task_and_case(self):
        saved = self.tool.execute_authorized(invocation(), {
            "action": "store",
            "case_id": "case-A",
            "content_base64": base64.b64encode(b"forensic bytes").decode("ascii"),
            "kind": "artifact",
            "classification": "restricted",
            "media_type": "application/octet-stream",
        })
        self.assertEqual(saved["status"], "ok")
        self.assertFalse(saved["origin_verified"])

        loaded = self.tool.execute_authorized(invocation(), {
            "action": "get", "case_id": "case-A", "evidence_id": saved["evidence_id"],
        })
        self.assertEqual(base64.b64decode(loaded["content_base64"]), b"forensic bytes")

        listed = self.tool.execute_authorized(invocation(), {
            "action": "list", "case_id": "case-A",
        })
        self.assertEqual(len(listed["items"]), 1)
        self.assertEqual(listed["items"][0]["classification"], "restricted")

        self.assertEqual(self.tool.execute_authorized(invocation(task="task-2"), {
            "action": "list", "case_id": "case-A",
        })["items"], [])
        self.assertEqual(self.tool.execute_authorized(invocation(principal="bob"), {
            "action": "list", "case_id": "case-A",
        })["items"], [])
        self.assertEqual(self.tool.execute_authorized(invocation(), {
            "action": "list", "case_id": "case-B",
        })["items"], [])
        self.assertTrue(self.audit.verify())

    def test_list_is_bounded_and_filtered_by_case_before_limit(self):
        for index in range(51):
            self.store.append(
                "task-1", "alice", "case:other:artifact", b"other",
                evidence_id=f"other-{index}",
            )
            self.store.append(
                "task-1", "alice", "case:case-A:artifact", b"target",
                evidence_id=f"target-{index}",
            )
        result = self.tool.execute_authorized(invocation(), {
            "action": "list", "case_id": "case-A",
        })
        self.assertEqual(len(result["items"]), 50)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["next_offset"], 50)
        next_page = self.tool.execute_authorized(invocation(), {
            "action": "list", "case_id": "case-A", "offset": result["next_offset"],
        })
        self.assertEqual(len(next_page["items"]), 1)
        self.assertFalse(next_page["truncated"])
        self.assertIsNone(next_page["next_offset"])

    def test_rejects_missing_or_mismatched_authenticated_identity(self):
        with self.assertRaises(PermissionError):
            self.tool.execute_authorized(
                SimpleNamespace(auth_context=None, principal_id="alice", task_id="task-1"),
                {"action": "list", "case_id": "case-A"},
            )
        mismatched = SimpleNamespace(
            auth_context=SimpleNamespace(principal=SimpleNamespace(principal_id="bob", enabled=True)),
            principal_id="alice", task_id="task-1",
        )
        with self.assertRaises(PermissionError):
            self.tool.execute_authorized(mismatched, {"action": "list", "case_id": "case-A"})
        disabled = invocation(enabled=False)
        with self.assertRaises(PermissionError):
            self.tool.execute_authorized(disabled, {"action": "list", "case_id": "case-A"})

    def test_audit_failure_prevents_evidence_write(self):
        class BrokenAudit:
            def append(self, event):
                raise RuntimeError("audit unavailable")

        tool = AuthorizedEvidenceTool(self.store, BrokenAudit())
        with self.assertRaises(RuntimeError):
            tool.execute_authorized(invocation(), {
                "action": "store", "case_id": "case-A",
                "content_base64": base64.b64encode(b"must not persist").decode("ascii"),
            })
        self.assertEqual(self.store.list_for_task("task-1", principal_id="alice"), ())

    def test_direct_handler_call_without_executor_context_is_denied(self):
        with self.assertRaises(PermissionError):
            self.tool(action="list", case_id="case-A")

    def test_store_rejects_caller_controlled_evidence_identifier(self):
        with self.assertRaisesRegex(ValueError, "generated by the trusted store"):
            self.tool.execute_authorized(invocation(), {
                "action": "store", "case_id": "case-A", "evidence_id": "chosen-by-caller",
                "content_base64": base64.b64encode(b"payload").decode("ascii"),
            })
        self.assertEqual(self.store.list_for_task("task-1", principal_id="alice"), ())

    def test_case_id_and_encoded_payload_are_bounded(self):
        with self.assertRaises(ValueError):
            self.tool.execute_authorized(invocation(), {"action": "list", "case_id": "../outside"})
        with self.assertRaises(ValueError):
            self.tool.execute_authorized(invocation(), {
                "action": "store", "case_id": "case-A", "content_base64": "not base64!",
            })


if __name__ == "__main__":
    unittest.main()
