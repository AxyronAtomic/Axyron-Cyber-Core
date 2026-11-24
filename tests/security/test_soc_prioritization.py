"""Tests for deterministic, principal-scoped SOC prioritization."""
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from security.soc.cases import CaseStatus, Severity, SQLiteSOCCaseStore
from security.soc.prioritization import build_priority_queue


class SOCPrioritizationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = SQLiteSOCCaseStore(Path(self.temp.name) / "soc.sqlite3")
        self.now = datetime.now(timezone.utc)
        self.critical = self.store.create_case(
            task_id="task-a", principal_id="analyst-a", title="Critical incident",
            description="", severity=Severity.CRITICAL,
        )
        self.low = self.store.create_case(
            task_id="task-b", principal_id="analyst-a", title="Low incident",
            description="", severity=Severity.LOW,
        )
        self.foreign = self.store.create_case(
            task_id="task-c", principal_id="analyst-b", title="Foreign incident",
            description="", severity=Severity.CRITICAL,
        )
        self.store.add_finding(
            case_id=self.critical.case_id, task_id="task-a", principal_id="analyst-a",
            title="Confirmed indicator", description="", severity=Severity.CRITICAL,
            confidence=0.99,
        )

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_ranks_critical_case_first_and_explains_score(self):
        queue = build_priority_queue(store=self.store, principal_id="analyst-a", now=self.now)
        self.assertEqual(queue[0].case_id, self.critical.case_id)
        self.assertEqual(queue[0].priority, "critical")
        self.assertEqual(queue[0].severity, Severity.CRITICAL)
        self.assertEqual({key for key, _ in queue[0].factors},
                         {"severity", "confidence", "freshness", "corroboration"})
        self.assertEqual(len(queue), 2)

    def test_principal_and_status_filters_are_enforced(self):
        queue = build_priority_queue(
            store=self.store, principal_id="analyst-a",
            statuses=(CaseStatus.OPEN,), now=self.now,
        )
        self.assertNotIn(self.foreign.case_id, {item.case_id for item in queue})
        self.assertEqual(len(queue), 2)
        other = build_priority_queue(
            store=self.store, principal_id="analyst-b", now=self.now
        )
        self.assertEqual(other[0].case_id, self.foreign.case_id)

    def test_invalid_time_and_bounds_rejected(self):
        with self.assertRaises(ValueError):
            build_priority_queue(store=self.store, principal_id="analyst-a",
                                 now=datetime(2026, 1, 1))
        with self.assertRaises(ValueError):
            build_priority_queue(store=self.store, principal_id="analyst-a",
                                 limit=0, now=self.now)

    def test_deterministic_for_fixed_snapshot_time(self):
        args = {"store": self.store, "principal_id": "analyst-a", "now": self.now}
        self.assertEqual(build_priority_queue(**args), build_priority_queue(**args))


if __name__ == "__main__":
    unittest.main()
