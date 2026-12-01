import tempfile
import unittest
from pathlib import Path

from core.audit.evidence import SQLiteEvidenceStore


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

    def test_existing_evidence_cannot_be_relabelled(self):
        self.store.put("alice", "item-1", b"same", media_type="text/plain")
        with self.assertRaises(ValueError):
            self.store.put("alice", "item-1", b"same", media_type="application/json")


if __name__ == "__main__":
    unittest.main()
