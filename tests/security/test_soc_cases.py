"""Regression tests for principal-scoped SOC cases and findings."""
import tempfile
import unittest
from pathlib import Path

from core.evidence import InMemoryEvidenceStore, InMemoryExecutionReceiptStore
from security.soc.cases import (
    CaseStatus, Severity, SQLiteSOCCaseStore,
)


class SOCCaseStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.evidence = InMemoryEvidenceStore()
        self.receipts = InMemoryExecutionReceiptStore()
        self.store = SQLiteSOCCaseStore(
            Path(self.temp.name) / "soc.sqlite3",
            evidence_store=self.evidence, receipt_store=self.receipts,
        )
        self.case = self.store.create_case(
            task_id="task-1", principal_id="analyst-1",
            title="Unexpected exposed service", description="Initial triage",
            severity=Severity.HIGH,
        )

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_case_finding_and_event_history(self):
        evidence = self.evidence.append(
            "task-1", "analyst-1", "scan-result", b'{"port": 443}',
        )
        finding = self.store.add_finding(
            case_id=self.case.case_id, task_id="task-1", principal_id="analyst-1",
            title="Unexpected TLS listener", description="Review service ownership",
            severity=Severity.MEDIUM, confidence=0.82,
            evidence_ids=(evidence.evidence_id,),
        )
        updated = self.store.transition_case(
            case_id=self.case.case_id, task_id="task-1", principal_id="analyst-1",
            new_status=CaseStatus.INVESTIGATING, reason="Analyst began triage",
        )
        self.assertEqual(updated.status, CaseStatus.INVESTIGATING)
        self.assertEqual(self.store.list_findings(
            case_id=self.case.case_id, principal_id="analyst-1"
        ), (finding,))
        events = self.store.list_events(
            case_id=self.case.case_id, principal_id="analyst-1"
        )
        self.assertEqual([x.event_type for x in events],
                         ["case.created", "finding.added", "case.status_changed"])
        self.assertEqual(
            len(self.store.list_cases(principal_id="analyst-1", statuses=(CaseStatus.INVESTIGATING,))),
            1,
        )
        self.assertEqual(self.store.list_cases(principal_id="analyst-2"), ())
        self.assertTrue(self.store.verify())

    def test_scope_is_enforced_for_case_and_evidence(self):
        with self.assertRaises(PermissionError):
            self.store.add_finding(
                case_id=self.case.case_id, task_id="task-2", principal_id="analyst-1",
                title="Cross task", description="", severity=Severity.HIGH,
                confidence=0.9,
            )
        evidence = self.evidence.append("task-2", "analyst-1", "other", b"x")
        with self.assertRaises(PermissionError):
            self.store.add_finding(
                case_id=self.case.case_id, task_id="task-1", principal_id="analyst-1",
                title="Wrong evidence scope", description="", severity=Severity.HIGH,
                confidence=0.9, evidence_ids=(evidence.evidence_id,),
            )
        self.assertIsNone(self.store.get_case(
            case_id=self.case.case_id, principal_id="analyst-2"
        ))

    def test_confidence_and_transition_rules(self):
        with self.assertRaises(ValueError):
            self.store.add_finding(
                case_id=self.case.case_id, task_id="task-1", principal_id="analyst-1",
                title="Bad confidence", description="", severity=Severity.LOW,
                confidence=1.5,
            )
        with self.assertRaises(ValueError):
            self.store.transition_case(
                case_id=self.case.case_id, task_id="task-1", principal_id="analyst-1",
                new_status=CaseStatus.CLOSED, reason="Skip investigation",
            )

    def test_closed_case_rejects_new_findings(self):
        self.store.transition_case(
            case_id=self.case.case_id, task_id="task-1", principal_id="analyst-1",
            new_status=CaseStatus.CLOSED, reason="No action required",
        )
        with self.assertRaises(ValueError):
            self.store.add_finding(
                case_id=self.case.case_id, task_id="task-1", principal_id="analyst-1",
                title="Late finding", description="", severity=Severity.LOW,
                confidence=0.5,
            )

    def test_event_and_finding_tables_are_append_only(self):
        self.store.add_finding(
            case_id=self.case.case_id, task_id="task-1", principal_id="analyst-1",
            title="Finding", description="", severity=Severity.LOW, confidence=0.6,
        )
        with self.assertRaises(Exception):
            self.store._db.execute(
                "UPDATE soc_case_events SET digest='forged' WHERE case_id=?",
                (self.case.case_id,),
            )
        with self.assertRaises(Exception):
            self.store._db.execute(
                "DELETE FROM soc_findings WHERE case_id=?", (self.case.case_id,)
            )
        self.assertTrue(self.store.verify())

    def test_reopen_and_integrity_after_restart(self):
        self.store.transition_case(
            case_id=self.case.case_id, task_id="task-1", principal_id="analyst-1",
            new_status=CaseStatus.INVESTIGATING, reason="Triage",
        )
        path = self.store.path
        self.store.close()
        reopened = SQLiteSOCCaseStore(path)
        try:
            self.assertTrue(reopened.verify())
            loaded = reopened.get_case(
                case_id=self.case.case_id, principal_id="analyst-1"
            )
            self.assertEqual(loaded.status, CaseStatus.INVESTIGATING)
            self.assertEqual(len(reopened.list_events(
                case_id=self.case.case_id, principal_id="analyst-1"
            )), 2)
        finally:
            reopened.close()
        self.store._closed = True


    def test_evidence_outbox_is_durable_idempotent_and_retryable(self):
        payload = {"kind": "scanner.evidence", "content": "c2Nhbg=="}
        first = self.store.enqueue_evidence_delivery(
            outbox_id="delivery-001", task_id="task-1",
            principal_id="analyst-1", payload=payload,
        )
        duplicate = self.store.enqueue_evidence_delivery(
            outbox_id="delivery-001", task_id="task-1",
            principal_id="analyst-1", payload=payload,
        )
        self.assertEqual(first, duplicate)
        self.assertEqual(first["status"], "pending")
        with self.assertRaises(ValueError):
            self.store.enqueue_evidence_delivery(
                outbox_id="delivery-001", task_id="task-2",
                principal_id="analyst-1", payload=payload,
            )
        self.assertTrue(self.store.record_evidence_delivery_failure(
            outbox_id="delivery-001", error="temporary evidence-store outage",
        ))
        self.assertEqual(self.store.list_pending_evidence_deliveries()[0]["attempts"], 1)

        path = self.store.path
        self.store.close()
        reopened = SQLiteSOCCaseStore(path)
        try:
            pending = reopened.list_pending_evidence_deliveries()
            self.assertEqual(len(pending), 1)
            self.assertEqual(pending[0]["last_error"], "temporary evidence-store outage")
            self.assertTrue(reopened.mark_evidence_delivered(outbox_id="delivery-001"))
            self.assertFalse(reopened.mark_evidence_delivered(outbox_id="delivery-001"))
            self.assertEqual(reopened.list_pending_evidence_deliveries(), ())
            self.assertTrue(reopened.verify())
        finally:
            reopened.close()
        self.store._closed = True


if __name__ == "__main__":
    unittest.main()
