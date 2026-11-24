"""Durability and isolation tests for the SQLite execution receipt journal."""
import tempfile
import unittest
from pathlib import Path

from core.evidence.execution import ToolExecutionReceipt
from core.evidence.sqlite_execution import SQLiteExecutionReceiptStore


def make_receipt(receipt_id="receipt-1", task_id="task-1", principal_id="analyst-1"):
    from datetime import datetime, timezone
    from hashlib import sha256
    now = datetime.now(timezone.utc)
    receipt = ToolExecutionReceipt(
        receipt_id=receipt_id, task_id=task_id, principal_id=principal_id,
        agent_id="asset-agent", agent_manifest_digest="a" * 64,
        tool_id="asset.inspect", tool_version="1.0", tool_handler_digest="b" * 64,
        action="inspect", resource="host.example", started_at=now, completed_at=now,
        output_sha256=sha256(b"{}").hexdigest(), output_bytes=2,
    )
    from dataclasses import replace
    return replace(receipt, digest=receipt.canonical_digest())


class SQLiteExecutionReceiptTests(unittest.TestCase):
    def test_receipts_survive_reopen_and_remain_principal_scoped(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipts.sqlite3"
            store = SQLiteExecutionReceiptStore(path)
            store.append(make_receipt())
            store.append(make_receipt("receipt-2", "task-1", "analyst-2"))
            self.assertTrue(store.verify())
            store.close()

            reopened = SQLiteExecutionReceiptStore(path)
            self.assertEqual(len(reopened.list_for_task("task-1", principal_id="analyst-1")), 1)
            self.assertEqual(len(reopened.list_for_task("task-1", principal_id="analyst-2")), 1)
            self.assertEqual(reopened.list_for_task("task-1", principal_id="analyst-3"), ())
            self.assertTrue(reopened.verify())
            reopened.close()

    def test_duplicate_receipt_id_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteExecutionReceiptStore(Path(directory) / "receipts.db")
            store.append(make_receipt())
            with self.assertRaises(ValueError):
                store.append(make_receipt())
            self.assertTrue(store.verify())
            store.close()

    def test_tampered_payload_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipts.db"
            store = SQLiteExecutionReceiptStore(path)
            store.append(make_receipt())
            with store._lock:
                store._db.execute(
                    "UPDATE execution_receipts SET payload=replace(payload,'host.example','evil.example')"
                )
            self.assertFalse(store.verify())
            with self.assertRaises(RuntimeError):
                store.list_for_task("task-1", principal_id="analyst-1")
            store.close()

    def test_invalid_scope_and_closed_store_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteExecutionReceiptStore(Path(directory) / "receipts.db")
            with self.assertRaises(ValueError):
                store.list_for_task("", principal_id="analyst-1")
            store.close()
            with self.assertRaises(RuntimeError):
                store.verify()


if __name__ == "__main__":
    unittest.main()
