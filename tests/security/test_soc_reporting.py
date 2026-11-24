"""Tests for scoped, integrity-gated SOC incident reports."""
import tempfile
import unittest
from pathlib import Path

from security.soc.cases import CaseStatus, Severity, SQLiteSOCCaseStore
from security.soc.reporting import build_incident_report


class SOCIncidentReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = SQLiteSOCCaseStore(Path(self.temp.name) / "soc.sqlite3")
        self.case = self.store.create_case(
            task_id="task-7", principal_id="principal-a",
            title="Suspicious service", description="Investigate exposed service",
            severity=Severity.HIGH,
        )
        self.store.add_finding(
            case_id=self.case.case_id, task_id="task-7", principal_id="principal-a",
            title="Unexpected listener", description="Listener requires review",
            severity=Severity.MEDIUM, confidence=0.91,
        )
        self.store.transition_case(
            case_id=self.case.case_id, task_id="task-7", principal_id="principal-a",
            new_status=CaseStatus.INVESTIGATING, reason="Analyst review started",
        )

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_report_contains_scoped_case_findings_and_verified_timeline(self):
        report = build_incident_report(
            store=self.store, case_id=self.case.case_id, principal_id="principal-a"
        )
        self.assertEqual(report.payload["case"]["status"], "investigating")
        self.assertEqual(len(report.payload["findings"]), 1)
        self.assertEqual(
            [event["event_type"] for event in report.payload["events"]],
            ["case.created", "finding.added", "case.status_changed"],
        )
        self.assertIn(report.digest, report.to_markdown())
        report.payload["case"]["title"] = "tampered in caller memory"
        self.assertEqual(report.payload["case"]["title"], "Suspicious service")
        encoded = report.to_json()
        self.assertIn('"schema_version":1', encoded)
        self.assertEqual(report.digest, __import__("json").loads(encoded)["sha256"])

    def test_report_refuses_other_principal(self):
        with self.assertRaises(KeyError):
            build_incident_report(
                store=self.store, case_id=self.case.case_id, principal_id="principal-b"
            )

    def test_report_refuses_store_integrity_failure(self):
        self.store._db.execute(
            "UPDATE soc_cases SET digest=? WHERE case_id=?", ("0" * 64, self.case.case_id)
        )
        with self.assertRaises(RuntimeError):
            build_incident_report(
                store=self.store, case_id=self.case.case_id, principal_id="principal-a"
            )


if __name__ == "__main__":
    unittest.main()
