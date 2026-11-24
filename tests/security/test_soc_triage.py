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

    def test_concurrent_store_instances_suppress_the_same_finding(self):
        import threading

        second_store = SQLiteSOCCaseStore(
            Path(self.temp.name) / "soc.sqlite3",
            evidence_store=self.evidence, receipt_store=self.receipts,
        )
        second_engine = SOCTriageEngine(second_store)
        barrier = threading.Barrier(2)
        output = {"findings": [{
            "title": "Concurrent duplicate", "description": "same batch",
            "severity": "high", "confidence": 0.95, "asset": "node-race",
            "category": "network",
        }]}
        summaries = []
        errors = []

        def run(engine):
            try:
                barrier.wait(timeout=3)
                summaries.append(engine.ingest(
                    task_id="task-race", principal_id="principal-race",
                    agent_id="agent", output=output,
                ))
            except Exception as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=run, args=(self.engine,)),
            threading.Thread(target=run, args=(second_engine,)),
        ]
        try:
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
            self.assertFalse(any(thread.is_alive() for thread in threads))
            self.assertEqual(errors, [])
            self.assertEqual(sum(item.findings_created for item in summaries), 1)
            self.assertEqual(sum(item.duplicates_suppressed for item in summaries), 1)
            self.assertTrue(self.store.verify())
        finally:
            second_store.close()

    def test_batch_rolls_back_case_and_findings_on_storage_failure(self):
        original = self.store.add_finding

        def fail_write(**kwargs):
            raise RuntimeError("simulated storage failure")

        self.store.add_finding = fail_write
        try:
            output = {"findings": [{
                "title": "Atomicity check", "description": "must roll back",
                "severity": "high", "confidence": 0.9, "asset": "node-atomic",
                "category": "integrity",
            }]}
            with self.assertRaisesRegex(RuntimeError, "simulated storage failure"):
                self.engine.ingest(
                    task_id="task-atomic", principal_id="principal-1",
                    agent_id="agent", output=output,
                )
        finally:
            self.store.add_finding = original

        self.assertEqual(self.store.list_cases(principal_id="principal-1"), ())
        self.assertTrue(self.store.verify())

    def test_deduplication_survives_store_reopen(self):
        output = {"findings": [{
            "title": "Persistent duplicate", "description": "same observation",
            "severity": "medium", "confidence": 0.8, "asset": "node-persist",
            "category": "host",
        }]}
        first = self.engine.ingest(
            task_id="task-persist", principal_id="principal-1",
            agent_id="agent", output=output,
        )
        self.store.close()
        self.store = SQLiteSOCCaseStore(
            Path(self.temp.name) / "soc.sqlite3",
            evidence_store=self.evidence, receipt_store=self.receipts,
        )
        self.engine = SOCTriageEngine(self.store)
        replay = self.engine.ingest(
            task_id="task-persist", principal_id="principal-1",
            agent_id="agent", output=output,
        )
        self.assertEqual(first.findings_created, 1)
        self.assertEqual(replay.findings_created, 0)
        self.assertEqual(replay.duplicates_suppressed, 1)
        self.assertTrue(self.store.verify())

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
