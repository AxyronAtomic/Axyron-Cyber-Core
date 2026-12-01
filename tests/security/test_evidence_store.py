import base64
import tempfile
import unittest
from types import SimpleNamespace
from pathlib import Path

from core.audit.evidence import AuthorizedEvidenceStoreTool, SQLiteEvidenceStore
from core.audit.trail import InMemoryAuditTrail


class SQLiteEvidenceStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "evidence"
        self.store = SQLiteEvidenceStore(self.root)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_put_get_and_list_are_owner_scoped(self):
        record = self.store.put("alice", "case-1:item-1", b"evidence bytes", media_type="text/plain")
        loaded = self.store.get("alice", "case-1:item-1")
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded[0], record)
        self.assertEqual(loaded[1], b"evidence bytes")
        self.assertIsNone(self.store.get("bob", "case-1:item-1"))
        self.assertEqual(len(self.store.list("alice")), 1)
        self.assertEqual(self.store.list("bob"), ())

    def test_evidence_identifier_is_immutable(self):
        self.store.put("alice", "item-1", b"original")
        with self.assertRaises(ValueError):
            self.store.put("alice", "item-1", b"replacement")
        self.assertEqual(self.store.get("alice", "item-1")[1], b"original")

    def test_identifier_cannot_be_claimed_by_another_owner(self):
        self.store.put("alice", "shared-id", b"evidence")
        with self.assertRaises(PermissionError):
            self.store.put("bob", "shared-id", b"evidence")

    def test_corrupted_blob_is_rejected(self):
        record = self.store.put("alice", "item-corrupt", b"original")
        blob = self.store._blob_path(record.sha256)
        blob.write_bytes(b"tampered")
        with self.assertRaises((RuntimeError, OSError)):
            self.store.get("alice", "item-corrupt")

    def test_size_limit_and_input_types_are_enforced(self):
        limited = SQLiteEvidenceStore(self.root / "limited", max_blob_bytes=4)
        try:
            with self.assertRaises(ValueError):
                limited.put("alice", "too-large", b"12345")
            with self.assertRaises(TypeError):
                limited.put("alice", "not-bytes", "text")
        finally:
            limited.close()

    def test_authorized_adapter_derives_owner_and_scopes_case(self):
        audit = InMemoryAuditTrail()
        adapter = AuthorizedEvidenceStoreTool(self.store, audit)
        invocation = SimpleNamespace(auth_context=SimpleNamespace(principal=SimpleNamespace(principal_id="alice")), task_id="task-1")
        stored = adapter.execute_authorized(invocation, {"action": "store", "case_id": "case-A", "evidence_id": "item-1", "content_base64": base64.b64encode(b"case evidence").decode("ascii")})
        self.assertEqual(stored["status"], "ok")
        self.assertEqual(stored["sha256"], self.store.get("alice", "case-A/item-1")[0].sha256)
        self.assertIsNone(self.store.get("alice", "case-B/item-1"))
        self.assertTrue(audit.verify())
        self.assertEqual(audit.events()[0].resource, "case:case-A/evidence:item-1")

    def test_authorized_adapter_rejects_missing_identity_or_task(self):
        adapter = AuthorizedEvidenceStoreTool(self.store, InMemoryAuditTrail())
        with self.assertRaises(PermissionError):
            adapter.execute_authorized(SimpleNamespace(auth_context=None, task_id="task-1"), {"action": "list", "case_id": "case-A"})
        context = SimpleNamespace(principal=SimpleNamespace(principal_id="alice"))
        with self.assertRaises(PermissionError):
            adapter.execute_authorized(SimpleNamespace(auth_context=context, task_id=None), {"action": "list", "case_id": "case-A"})

    def test_authorized_adapter_fails_closed_when_audit_unavailable(self):
        class BrokenAudit:
            def append(self, event):
                raise RuntimeError("audit unavailable")
        adapter = AuthorizedEvidenceStoreTool(self.store, BrokenAudit())
        invocation = SimpleNamespace(auth_context=SimpleNamespace(principal=SimpleNamespace(principal_id="alice")), task_id="task-1")
        with self.assertRaises(RuntimeError):
            adapter.execute_authorized(invocation, {"action": "store", "case_id": "case-A", "evidence_id": "item-1", "content_base64": base64.b64encode(b"evidence").decode("ascii")})
        self.assertIsNone(self.store.get("alice", "case-A/item-1"))

    def test_existing_evidence_cannot_be_relabelled(self):
        self.store.put("alice", "item-1", b"same", media_type="text/plain")
        with self.assertRaises(ValueError):
            self.store.put("alice", "item-1", b"same", media_type="application/json")


if __name__ == "__main__":
    unittest.main()
