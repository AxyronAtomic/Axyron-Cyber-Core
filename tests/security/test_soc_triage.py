"""Tests for validated SOC agent-output ingestion and triage."""
import tempfile
import unittest
from pathlib import Path

from core.evidence import InMemoryEvidenceStore, InMemoryExecutionReceiptStore
from security.soc import SQLiteSOCCaseStore
from security.soc.triage import SOCTriageEngine


class SOCTriageEngineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.evidence = InMemoryEvidenceStore()
        self.receipts = InMemoryExecutionReceiptStore()
        self.store = SQLiteSOCCaseStore(
            Path(self.temp.name) / "soc.sqlite3",
            evidence_store=self.evidence, receipt_store=self.receipts,
        )
        self.engine = SOCTriageEngine(self.store)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_groups_by_asset_and_category_and_deduplicates_replays(self):
        output = {"findings": [
            {"title": "TLS listener exposed", "description": "Review ownership",
             "severity": "high", "confidence": 0.91, "asset": "edge-1",
             "category": "network"},
            {"title": "TLS listener exposed", "description": "Review ownership",
             "severity": "high", "confidence": 0.91, "asset": "edge-1",
             "category": "network"},
            {"title": "Outdated package", "description": "Patch available",
             "severity": "medium", "confidence": 0.8, "asset": "host-2",
             "category": "vulnerability"},
        ]}
        first = self.engine.ingest(
            task_id="task-1", principal_id="principal-1",
            agent_id="network-agent", output=output,
        )
        self.assertEqual(first.cases_created, 2)
        self.assertEqual(first.findings_created, 2)
        self.assertEqual(first.duplicates_suppressed, 1)

        replay = self.engine.ingest(
            task_id="task-1", principal_id="principal-1",
            agent_id="network-agent", output=output,
        )
        self.assertEqual(replay.cases_created, 0)
        self.assertEqual(replay.findings_created, 0)
        self.assertEqual(replay.duplicates_suppressed, 3)
        self.assertEqual(len(self.store.list_cases(principal_id="principal-1")), 2)
        self.assertTrue(self.store.verify())

    def test_references_must_be_verified_and_in_exact_scope(self):
        evidence = self.evidence.append("task-other", "principal-1", "scan", b"x")
        output = {"findings": [{
            "title": "Finding", "description": "", "severity": "low",
            "confidence": 0.5, "evidence_ids": [evidence.evidence_id],
        }]}
        with self.assertRaises(PermissionError):
            self.engine.ingest(
                task_id="task-1", principal_id="principal-1",
                agent_id="agent", output=output,
            )
        self.assertEqual(self.store.list_cases(principal_id="principal-1"), ())

    def test_rejects_untrusted_schema_and_invalid_confidence_before_writes(self):
        with self.assertRaises(ValueError):
            self.engine.ingest(
                task_id="task-1", principal_id="principal-1", agent_id="agent",
                output={"findings": [{"title": "x", "description": "",
                    "severity": "critical", "confidence": 0.9,
                    "principal_id": "attacker"}]},
            )
        with self.assertRaises(ValueError):
            self.engine.ingest(
                task_id="task-1", principal_id="principal-1", agent_id="agent",
                output={"findings": [{"title": "x", "description": "",
                    "severity": "critical", "confidence": float("nan")}]},
            )
        self.assertEqual(self.store.list_cases(principal_id="principal-1"), ())

    def test_scope_prevents_cross_task_and_cross_principal_correlation(self):
        output = {"findings": [{"title": "Same alert", "description": "Same",
            "severity": "medium", "confidence": 0.7, "asset": "node-1",
            "category": "host"}]}
        a = self.engine.ingest(task_id="task-1", principal_id="p1",
                               agent_id="agent", output=output)
        b = self.engine.ingest(task_id="task-2", principal_id="p1",
                               agent_id="agent", output=output)
        c = self.engine.ingest(task_id="task-1", principal_id="p2",
                               agent_id="agent", output=output)
        self.assertEqual(a.cases_created, 1)
        self.assertEqual(b.cases_created, 1)
        self.assertEqual(c.cases_created, 1)
        self.assertNotEqual(a.case_ids[0], b.case_ids[0])
        self.assertNotEqual(a.case_ids[0], c.case_ids[0])


if __name__ == "__main__":
    unittest.main()
