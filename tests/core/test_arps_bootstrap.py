from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.protection.assessment import ARPSAssessment
from core.protection.bootstrap import assess_and_record_startup
from core.protection.sqlite_store import ARPSStateStore
from core.protection.state_machine import ARPSClassification, ARPSState, ARPSEvent


class _IntegrityGuard:
    def __init__(self, *, verified=True, findings=()):
        self.verified = verified
        self.findings = findings

    def verify(self):
        from types import SimpleNamespace
        return SimpleNamespace(
            verified=self.verified,
            findings=tuple(SimpleNamespace(reason=reason) for reason in self.findings),
        )


class _LicenseGuard:
    def __init__(self, status="active", *, error=False):
        self.status = status
        self.error = error

    def verify(self):
        from types import SimpleNamespace
        if self.error:
            raise RuntimeError("fixture license verification failure")
        return SimpleNamespace(status=self.status)


def _assessor(classification):
    from core.protection.assessment import ARPSAssessor
    from core.protection.state_machine import ARPSClassification

    if classification is ARPSClassification.TAMPER_CONFIRMED:
        integrity = _IntegrityGuard(findings=("HASH_MISMATCH",))
        license_guard = _LicenseGuard()
    elif classification is ARPSClassification.TRUST_REVIEW:
        integrity = _IntegrityGuard(verified=False, findings=("SIGNATURE_INVALID",))
        license_guard = _LicenseGuard()
    elif classification is ARPSClassification.OPERATIONAL_REVIEW:
        integrity = _IntegrityGuard(findings=("CRITICAL_FILE_UNREADABLE_OR_UNSAFE",))
        license_guard = _LicenseGuard()
    elif classification is ARPSClassification.LICENSE_REVIEW:
        integrity = _IntegrityGuard()
        license_guard = _LicenseGuard(error=True)
    elif classification is ARPSClassification.OFFLINE_ALLOWED:
        integrity = _IntegrityGuard()
        license_guard = _LicenseGuard("offline_grace")
    else:
        integrity = _IntegrityGuard()
        license_guard = _LicenseGuard("active")
    return ARPSAssessor(integrity_guard=integrity, license_guard=license_guard)


class ARPSStartupBootstrapTests(unittest.TestCase):
    def _store(self, directory):
        return ARPSStateStore(Path(directory) / "arps.sqlite3")

    def test_bootstrap_rejects_untrusted_duck_typed_assessor(self):
        class FakeAssessor:
            def assess(self):
                from core.protection.assessment import ARPSAssessment
                return ARPSAssessment(ARPSClassification.CLEAN, "fake")

        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                with self.assertRaisesRegex(TypeError, "trusted ARPSAssessor"):
                    assess_and_record_startup(store, FakeAssessor())
                self.assertEqual(store.state, ARPSState.UNVERIFIED)
                self.assertEqual(store.history(), ())

    def test_initial_clean_assessment_enables_normal_state(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                result = assess_and_record_startup(store, _assessor(ARPSClassification.CLEAN))
                self.assertEqual(result.classification, ARPSClassification.CLEAN)
                self.assertEqual(store.state, ARPSState.NORMAL)
                self.assertEqual(store.history()[0].event, ARPSEvent.INITIAL_VERIFICATION_PASSED)

    def test_initial_license_failure_enters_review_not_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                assess_and_record_startup(store, _assessor(ARPSClassification.LICENSE_REVIEW))
                self.assertEqual(store.state, ARPSState.LICENSE_REVIEW)
                self.assertFalse(any(e.to_state is ARPSState.CLEANUP_PENDING for e in store.history()))

    def test_initial_signed_tamper_enters_lockdown(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                assess_and_record_startup(store, _assessor(ARPSClassification.TAMPER_CONFIRMED))
                self.assertEqual(store.state, ARPSState.LOCKDOWN)
                self.assertEqual(
                    [event.to_state for event in store.history()],
                    [ARPSState.TAMPER_CONFIRMED, ARPSState.LOCKDOWN],
                )

    def test_license_review_recovers_only_after_clean_integrity_and_license(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                store.transition(ARPSEvent.INITIAL_LICENSE_REVIEW)
                assess_and_record_startup(store, _assessor(ARPSClassification.CLEAN))
                self.assertEqual(store.state, ARPSState.NORMAL)

    def test_lockdown_is_never_cleared_by_clean_startup_assessment(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                store.transition(ARPSEvent.INITIAL_TAMPER_CONFIRMED)
                store.transition(ARPSEvent.LOCKDOWN_APPLIED)
                before = store.history()
                assess_and_record_startup(store, _assessor(ARPSClassification.CLEAN))
                self.assertEqual(store.state, ARPSState.LOCKDOWN)
                self.assertEqual(store.history(), before)

    def test_recovery_pending_is_never_auto_consumed(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                store.transition(ARPSEvent.INITIAL_TAMPER_CONFIRMED)
                store.transition(ARPSEvent.LOCKDOWN_APPLIED)
                store.transition(ARPSEvent.RECOVERY_CHALLENGE_ISSUED)
                before = store.history()
                assess_and_record_startup(store, _assessor(ARPSClassification.CLEAN))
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
                assess_and_record_startup(store, _assessor(ARPSClassification.CLEAN))
                self.assertEqual(store.state, ARPSState.RECOVERY_PENDING)
                self.assertEqual(store.history(), before)

    def _enter_recovered_license_required(self, store):
        from core.protection.sqlite_store import _RECOVERY_COMPLETION_CAPABILITY
        store.transition(ARPSEvent.INITIAL_TAMPER_CONFIRMED)
        store.transition(ARPSEvent.LOCKDOWN_APPLIED)
        store.transition(ARPSEvent.RECOVERY_CHALLENGE_ISSUED)
        store.transition(
            ARPSEvent.RECOVERY_ACTIONS_COMPLETED,
            _recovery_completion_capability=_RECOVERY_COMPLETION_CAPABILITY,
        )

    def test_post_recovery_clean_integrity_and_active_license_enable_recovered(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                self._enter_recovered_license_required(store)
                result = assess_and_record_startup(store, _assessor(ARPSClassification.CLEAN))
                self.assertEqual(result.license_status, "active")
                self.assertEqual(store.state, ARPSState.RECOVERED)
                self.assertEqual(store.history()[-1].event, ARPSEvent.POST_RECOVERY_VERIFICATION_PASSED)

    def test_post_recovery_invalid_license_returns_to_license_review(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                self._enter_recovered_license_required(store)
                assess_and_record_startup(store, _assessor(ARPSClassification.LICENSE_REVIEW))
                self.assertEqual(store.state, ARPSState.LICENSE_REVIEW)
                self.assertEqual(store.history()[-1].event, ARPSEvent.POST_RECOVERY_LICENSE_INVALID)

    def test_post_recovery_integrity_mismatch_returns_to_lockdown(self):
        with tempfile.TemporaryDirectory() as directory:
            with self._store(directory) as store:
                self._enter_recovered_license_required(store)
                assess_and_record_startup(store, _assessor(ARPSClassification.TAMPER_CONFIRMED))
                self.assertEqual(store.state, ARPSState.LOCKDOWN)
                self.assertEqual(store.history()[-1].event, ARPSEvent.POST_RECOVERY_INTEGRITY_FAILED)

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
                assess_and_record_startup(store, _assessor(ARPSClassification.OFFLINE_ALLOWED))
                self.assertEqual(store.state, ARPSState.OFFLINE_LEASE)


if __name__ == "__main__":
    unittest.main()
