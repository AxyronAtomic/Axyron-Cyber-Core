"""Tests for replay-safe SOC alert-source monitoring."""
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from core.evidence import InMemoryEvidenceStore, InMemoryExecutionReceiptStore
from security.soc import (
    SOCSourceAlert, SOCSourceBatch, SOCSourceMonitor,
    SQLiteSOCCaseStore, SOCTriageEngine,
)


class _FakeSource:
    source_id = "fixture"

    def __init__(self, alerts):
        self.alerts = list(alerts)
        self.calls = []

    def poll(self, *, cursor, limit):
        self.calls.append(cursor)
        return SOCSourceBatch(
            source_id=self.source_id,
            next_cursor=str(len(self.calls)),
            alerts=tuple(self.alerts),
            fetched_at=datetime.now(timezone.utc),
        )


class SOCSourceMonitorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.evidence = InMemoryEvidenceStore()
        self.receipts = InMemoryExecutionReceiptStore()
        self.store = SQLiteSOCCaseStore(
            Path(self.temp.name) / "soc.sqlite3",
            evidence_store=self.evidence, receipt_store=self.receipts,
        )
        self.triage = SOCTriageEngine(self.store)
        self.monitor = SOCSourceMonitor(store=self.store, triage=self.triage)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def _alert(self):
        return SOCSourceAlert(
            source_id="fixture", event_id="evt-1", cursor="1",
            finding={
                "title": "Source alert", "description": "fixture",
                "severity": "high", "confidence": 0.9,
                "asset": "node-1", "category": "source",
            },
        )

    def test_cursor_advances_after_successful_ingestion(self):
        source = _FakeSource([self._alert()])
        result = self.monitor.poll_once(
            source=source, task_id="task-1", principal_id="p1", agent_id="agent",
        )
        self.assertIsNone(result.previous_cursor)
        self.assertEqual(result.committed_cursor, "1")
        self.assertEqual(self.store.get_source_cursor(
            principal_id="p1", source_id="fixture"), "1")
        self.assertEqual(source.calls, [None])

    def test_replay_after_cursor_loss_is_deduplicated(self):
        source = _FakeSource([self._alert()])
        first = self.monitor.poll_once(
            source=source, task_id="task-1", principal_id="p1", agent_id="agent",
        )
        self.store.save_source_cursor(
            principal_id="p1", source_id="fixture", cursor="0"
        )
        replay = self.monitor.poll_once(
            source=source, task_id="task-1", principal_id="p1", agent_id="agent",
        )
        self.assertEqual(first.alerts_ingested, 1)
        self.assertEqual(replay.alerts_ingested, 0)
        self.assertEqual(replay.duplicate_findings, 1)
        self.assertTrue(self.store.verify())

    def test_invalid_source_batch_cannot_advance_cursor(self):
        class BadSource:
            source_id = "fixture"

            def poll(self, *, cursor, limit):
                return object()

        with self.assertRaises(TypeError):
            self.monitor.poll_once(
                source=BadSource(), task_id="task-1", principal_id="p1",
                agent_id="agent",
            )
        self.assertIsNone(self.store.get_source_cursor(
            principal_id="p1", source_id="fixture"))

    def test_duplicate_source_event_ids_are_rejected(self):
        alert = self._alert()
        duplicate = SOCSourceAlert(
            source_id="fixture", event_id=alert.event_id, cursor="2",
            finding=alert.finding,
        )
        with self.assertRaises(ValueError):
            SOCSourceBatch(
                source_id="fixture", next_cursor="2",
                alerts=(alert, duplicate),
                fetched_at=datetime.now(timezone.utc),
            )


if __name__ == "__main__":
    unittest.main()
