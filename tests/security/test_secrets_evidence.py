import os
import tempfile
import unittest
from pathlib import Path

from core.evidence import EvidenceClassification, InMemoryEvidenceStore
from core.secrets import EncryptedFileSecretStore, InMemorySecretStore, SecretRedactor


class SecretEvidenceTests(unittest.TestCase):
    def test_secret_is_owner_scoped_and_revocable(self):
        store = InMemorySecretStore()
        sid = store.put("alice", "TOP-SECRET")
        self.assertIsNone(store.get("bob", sid))
        self.assertEqual(store.get("alice", sid), "TOP-SECRET")
        store.revoke("alice", sid)
        self.assertIsNone(store.get("alice", sid))
        self.assertNotEqual(store.reference(sid), "TOP-SECRET")

    def test_encrypted_file_secret_store_is_owner_scoped_and_redacted_at_rest(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "secrets.sqlite3"
            key = Path(tmp) / "secrets.key"
            store = EncryptedFileSecretStore(db, key_path=key)
            sid = store.put("alice", "TOP-SECRET")
            self.assertEqual(store.get("alice", sid), "TOP-SECRET")
            self.assertIsNone(store.get("bob", sid))
            store.revoke("alice", sid)
            self.assertIsNone(store.get("alice", sid))
            store.close()

            raw_db = db.read_bytes()
            raw_key = key.read_bytes()
            self.assertNotIn(b"TOP-SECRET", raw_db)
            self.assertNotIn(b"TOP-SECRET", raw_key)
            if os.name == "posix":
                self.assertEqual(os.stat(db).st_mode & 0o777, 0o600)
                self.assertEqual(os.stat(key).st_mode & 0o777, 0o600)

            reopened = EncryptedFileSecretStore(db, key_path=key)
            self.assertIsNone(reopened.get("alice", sid))
            reopened.close()

    def test_secret_redactor_masks_known_secrets_and_sensitive_fields(self):
        redactor = SecretRedactor(["TOP-SECRET"])
        text = "Authorization: Bearer TOP-SECRET and token=TOP-SECRET"
        redacted = redactor.redact_text(text)
        self.assertNotIn("TOP-SECRET", redacted)
        self.assertIn("[REDACTED]", redacted)
        mapping = redactor.redact_mapping({
            "password": "pw",
            "nested": {"api_key": "abc", "safe": "ok", "note": "Bearer xyz"},
        })
        self.assertEqual(mapping["password"], "[REDACTED]")
        self.assertEqual(mapping["nested"]["api_key"], "[REDACTED]")
        self.assertEqual(mapping["nested"]["safe"], "ok")
        self.assertNotIn("xyz", mapping["nested"]["note"])

    def test_evidence_digest_binds_task_principal_and_claimed_source(self):
        store = InMemoryEvidenceStore()
        record = store.append("task-1", "alice", "tool.output", b"evidence",
                              source_label="scanner-A",
                              classification=EvidenceClassification.INTERNAL)
        self.assertEqual(record.digest, record.canonical_digest())
        self.assertEqual(record.task_id, "task-1")
        self.assertEqual(record.principal_id, "alice")
        self.assertEqual(record.classification, EvidenceClassification.INTERNAL)
        self.assertEqual(record.source_label_unverified, "scanner-A")
        self.assertFalse(record.origin_verified)
        self.assertTrue(store.verify())

    def test_evidence_reads_are_principal_scoped(self):
        store = InMemoryEvidenceStore()
        store.append("task-1", "alice", "tool.output", b"alice")
        store.append("task-1", "bob", "tool.output", b"bob")
        self.assertEqual([r.content for r in store.list_for_task("task-1", principal_id="alice")],
                         [b"alice"])
        self.assertEqual(store.list_for_task("task-1", principal_id="mallory"), ())

    def test_digest_detects_mutated_envelope_fields(self):
        store = InMemoryEvidenceStore()
        record = store.append("task-1", "alice", "tool.output", b"evidence")
        from dataclasses import replace
        altered = replace(record, task_id="task-2")
        self.assertNotEqual(record.digest, altered.canonical_digest())
        self.assertTrue(store.verify())

    def test_evidence_size_and_types_are_bounded(self):
        store = InMemoryEvidenceStore()
        with self.assertRaises(ValueError):
            store.append("task", "alice", "tool.output", b"x" * (1024 * 1024 + 1))
        with self.assertRaises(TypeError):
            store.append("task", "alice", "tool.output", "not bytes")
        with self.assertRaises(TypeError):
            store.append("task", "alice", "tool.output", b"ok", classification="internal")


if __name__ == "__main__":
    unittest.main()
