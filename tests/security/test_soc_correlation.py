"""Tests for durable, principal-scoped cross-task SOC correlation."""
import tempfile
import unittest
from pathlib import Path

from security.soc import SQLiteSOCCaseStore
from security.soc.correlation import correlate_alerts
from security.soc.triage import SOCTriageEngine


class SOCCorrelationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = SQLiteSOCCaseStore(Path(self.temp.name) / "soc.sqlite3")
        self.engine = SOCTriageEngine(self.store)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    @staticmethod
    def output(confidence=0.7, severity="high"):
        return {"findings": [{
            "title": "Unexpected SSH exposure",
            "description": "TCP service reachable outside the approved baseline",
            "severity": severity,
            "confidence": confidence,
            "asset": "edge-01",
            "category": "network",
        }]}

    def test_correlates_across_tasks_without_merging_cases(self):
        first = self.engine.ingest(
            task_id="scan-1", principal_id="tenant-a",
            agent_id="exposure-agent", output=self.output(0.7, "medium"),
        )
        second = self.engine.ingest(
            task_id="scan-2", principal_id="tenant-a",
            agent_id="exposure-agent", output=self.output(0.93, "critical"),
        )
        clusters = correlate_alerts(self.store, principal_id="tenant-a")
        self.assertEqual(len(clusters), 1)
        cluster = clusters[0]
        self.assertEqual(cluster.occurrence_count, 2)
        self.assertEqual(cluster.task_ids, ("scan-1", "scan-2"))
        self.assertEqual(cluster.severity.value, "critical")
        self.assertEqual(len(cluster.case_ids), 2)
        self.assertNotEqual(first.case_ids[0], second.case_ids[0])
        self.assertEqual(len(cluster.finding_ids), 2)

    def test_principal_isolation(self):
        self.engine.ingest(task_id="scan-1", principal_id="tenant-a",
                           agent_id="agent", output=self.output())
        self.engine.ingest(task_id="scan-2", principal_id="tenant-b",
                           agent_id="agent", output=self.output())
        clusters = correlate_alerts(self.store, principal_id="tenant-a")
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0].task_ids, ("scan-1",))

    def test_identity_ignores_confidence_and_severity(self):
        self.engine.ingest(task_id="scan-1", principal_id="tenant-a",
                           agent_id="agent", output=self.output(0.5, "low"))
        self.engine.ingest(task_id="scan-2", principal_id="tenant-a",
                           agent_id="agent", output=self.output(1.0, "high"))
        cluster = correlate_alerts(self.store, principal_id="tenant-a")[0]
        self.assertEqual(cluster.occurrence_count, 2)
        self.assertEqual(cluster.severity.value, "high")

    def test_rejects_invalid_scope_and_limit(self):
        with self.assertRaises(ValueError):
            correlate_alerts(self.store, principal_id=" ")
        with self.assertRaises(ValueError):
            correlate_alerts(self.store, principal_id="tenant-a", limit=0)


if __name__ == "__main__":
    unittest.main()
