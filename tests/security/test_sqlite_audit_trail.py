"""Durable SQLite audit trail regression tests."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from core.audit.sqlite_trail import SQLiteAuditTrail
from core.audit.trail import AuditEvent


class SQLiteAuditTrailTests(unittest.TestCase):
    def test_append_verify_and_restart_persistence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "audit.sqlite3"
            trail = SQLiteAuditTrail(path)
            first = trail.append(AuditEvent("", "authorization", "alice", "task.execute", "task:x:y", False, "denied"))
            second = trail.append(AuditEvent("", "authorization", "alice", "task.execute", "task:x:z", True, "allowed"))
            self.assertEqual(second.previous_digest, first.digest)
            self.assertTrue(trail.integrity_check())
            trail.close()
            reopened = SQLiteAuditTrail(path)
            self.assertTrue(reopened.verify())
            self.assertEqual(len(reopened.events()), 2)
            reopened.close()

    def test_duplicate_event_id_with_same_payload_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            trail = SQLiteAuditTrail(Path(directory) / "audit.sqlite3")
            event = AuditEvent("fixed-id", "authorization", "alice", "read", "x", False, "denied")
            first = trail.append(event)
            second = trail.append(event)
            self.assertEqual(first.digest, second.digest)
            self.assertTrue(trail.verify())
            self.assertEqual(len(trail.events()), 1)
            trail.close()
        
    def test_duplicate_event_id_with_different_payload_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            trail = SQLiteAuditTrail(Path(directory) / "audit.sqlite3")
            event = AuditEvent("fixed-id", "authorization", "alice", "read", "x", False, "denied")
            trail.append(event)
            with self.assertRaises(ValueError):
                trail.append(AuditEvent("fixed-id", "authorization", "alice", "read", "x", True, "allowed"))
            self.assertTrue(trail.verify())
            self.assertEqual(len(trail.events()), 1)
            trail.close()

    def test_tampered_event_is_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "audit.sqlite3"
            trail = SQLiteAuditTrail(path)
            trail.append(AuditEvent("", "authorization", "alice", "read", "x", False, "denied"))
            trail.close()
            connection = sqlite3.connect(path)
            connection.execute("UPDATE audit_events SET reason='changed'")
            connection.commit()
            connection.close()
            reopened = SQLiteAuditTrail(path)
            self.assertFalse(reopened.verify())
            self.assertFalse(reopened.integrity_check())
            reopened.close()

    def test_closed_trail_rejects_writes_and_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            trail = SQLiteAuditTrail(Path(directory) / "audit.sqlite3")
            trail.close()
            with self.assertRaises(RuntimeError):
                trail.append(AuditEvent("", "authorization", None, "read", "x", False, "closed"))
            with self.assertRaises(RuntimeError):
                trail.events()


    def test_audit_sanitizes_sensitive_reason_before_persistence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "audit.sqlite3"
            trail = SQLiteAuditTrail(path)
            sample = "demo-value-not-a-real-credential"
            stored = trail.append(AuditEvent(
                "", "authorization", "alice", "inspect",
                "service", False, "password=" + sample,
            ))
            self.assertNotIn(sample, stored.reason)
            self.assertIn("[REDACTED]", stored.reason)
            raw = sqlite3.connect(path).execute(
                "SELECT reason FROM audit_events"
            ).fetchone()[0]
            self.assertNotIn(sample, raw)
            self.assertTrue(trail.verify())
            trail.close()

if __name__ == "__main__":
    unittest.main()
