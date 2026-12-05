from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.protection.assessment import ARPSAssessment
from core.protection.bootstrap import assess_and_record_startup
from core.protection.sqlite_store import ARPSStateStore
from core.protection.state_machine import ARPSClassification, ARPSState, ARPSEvent


class _Assessor:
    def __init__(self, classification):
        self.classification = classification

    def assess(self):
        return ARPSAssessment(self.classification, "fixture")


class ARPSStartupBootstrapTests(unittest.TestCase):
    def _store(self, directory):
        return ARPSStateStore(Path(directory) / "arps.sqlite3")

    def test_initial_clean_assessment_enables_normal_state(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                result = assess_and_record_startup(store, _Assessor(ARPSClassification.CLEAN))
                self.assertEqual(result.classification, ARPSClassification.CLEAN)
                self.assertEqual(store.state, ARPSState.NORMAL)
                self.assertEqual(store.history()[0].event, ARPSEvent.INITIAL_VERIFICATION_PASSED)

    def test_initial_license_failure_enters_review_not_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                assess_and_record_startup(store, _Assessor(ARPSClassification.LICENSE_REVIEW))
                self.assertEqual(store.state, ARPSState.LICENSE_REVIEW)
                self.assertFalse(any(e.to_state is ARPSState.CLEANUP_PENDING for e in store.history()))

    def test_initial_signed_tamper_enters_lockdown(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                assess_and_record_startup(store, _Assessor(ARPSClassification.TAMPER_CONFIRMED))
                self.assertEqual(store.state, ARPSState.LOCKDOWN)
                self.assertEqual(
                    [event.to_state for event in store.history()],
                    [ARPSState.TAMPER_CONFIRMED, ARPSState.LOCKDOWN],
                )

    def test_license_review_recovers_only_after_clean_integrity_and_license(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                store.transition(ARPSEvent.INITIAL_LICENSE_REVIEW)
                assess_and_record_startup(store, _Assessor(ARPSClassification.CLEAN))
                self.assertEqual(store.state, ARPSState.NORMAL)

    def test_lockdown_is_never_cleared_by_clean_startup_assessment(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                store.transition(ARPSEvent.INITIAL_TAMPER_CONFIRMED)
                store.transition(ARPSEvent.LOCKDOWN_APPLIED)
                before = store.history()
                assess_and_record_startup(store, _Assessor(ARPSClassification.CLEAN))
                self.assertEqual(store.state, ARPSState.LOCKDOWN)
                self.assertEqual(store.history(), before)

    def test_recovery_pending_is_never_auto_consumed(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                store.transition(ARPSEvent.INITIAL_TAMPER_CONFIRMED)
                store.transition(ARPSEvent.LOCKDOWN_APPLIED)
                store.transition(ARPSEvent.RECOVERY_CHALLENGE_ISSUED)
                before = store.history()
                assess_and_record_startup(store, _Assessor(ARPSClassification.CLEAN))
                self.assertEqual(store.state, ARPSState.RECOVERY_PENDING)
                self.assertEqual(store.history(), before)

    def test_recovery_completion_cannot_be_bypassed_by_startup_assessment(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                store.transition(ARPSEvent.INITIAL_TAMPER_CONFIRMED)
                store.transition(ARPSEvent.LOCKDOWN_APPLIED)
                store.transition(ARPSEvent.RECOVERY_CHALLENGE_ISSUED)
                with self.assertRaises(PermissionError):
                    store.transition(ARPSEvent.RECOVERY_ACTIONS_COMPLETED)
                before = store.history()
                assess_and_record_startup(store, _Assessor(ARPSClassification.CLEAN))
                self.assertEqual(store.state, ARPSState.RECOVERY_PENDING)
                self.assertEqual(store.history(), before)

    def test_post_recovery_state_cannot_be_changed_without_assessment_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                store.transition(ARPSEvent.INITIAL_TAMPER_CONFIRMED)
                store.transition(ARPSEvent.LOCKDOWN_APPLIED)
                store.transition(ARPSEvent.RECOVERY_CHALLENGE_ISSUED)
                # The preceding recovery-completion transition is guarded too.
                from core.protection.sqlite_store import _RECOVERY_COMPLETION_CAPABILITY
                store.transition(
                    ARPSEvent.RECOVERY_ACTIONS_COMPLETED,
                    _recovery_completion_capability=_RECOVERY_COMPLETION_CAPABILITY,
                )
                before = store.history()
                with self.assertRaisesRegex(PermissionError, "ARPS assessment gate"):
                    store.transition(ARPSEvent.POST_RECOVERY_VERIFICATION_PASSED)
                self.assertEqual(store.state, ARPSState.RECOVERED_LICENSE_REQUIRED)
                self.assertEqual(store.history(), before)

    def test_clean_assessment_does_not_turn_offline_grace_into_online_normal(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                store.transition(ARPSEvent.INITIAL_OFFLINE_LEASE_VALID)
                assess_and_record_startup(store, _Assessor(ARPSClassification.OFFLINE_ALLOWED))
                self.assertEqual(store.state, ARPSState.OFFLINE_LEASE)


if __name__ == "__main__":
    unittest.main()
