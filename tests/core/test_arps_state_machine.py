from __future__ import annotations

import unittest

from core.protection.state_machine import (
    ARPSClassification,
    ARPSEvent,
    ARPSState,
    ARPSStateMachine,
    IntegrityEvidence,
    InvalidARPSTransition,
    LicenseCondition,
    classify_integrity,
    classify_license,
)


class ARPSClassificationTests(unittest.TestCase):
    def test_only_authenticated_manifest_with_critical_mismatch_confirms_tampering(self):
        evidence = IntegrityEvidence(
            trust_anchor_valid=True,
            manifest_signature_valid=True,
            findings=("HASH_MISMATCH",),
        )
        self.assertEqual(classify_integrity(evidence), ARPSClassification.TAMPER_CONFIRMED)

    def test_invalid_or_missing_trust_never_confirms_tampering(self):
        for evidence in (
            IntegrityEvidence(False, True, ("HASH_MISMATCH",)),
            IntegrityEvidence(True, False, ("HASH_MISMATCH",)),
            IntegrityEvidence(None, True, ("HASH_MISMATCH",)),
            IntegrityEvidence(True, None, ("HASH_MISMATCH",)),
        ):
            with self.subTest(evidence=evidence):
                self.assertEqual(classify_integrity(evidence), ARPSClassification.TRUST_REVIEW)

    def test_unknown_findings_and_verification_errors_require_review(self):
        self.assertEqual(
            classify_integrity(IntegrityEvidence(True, True, ("INSTALLATION_ROOT_INVALID",))),
            ARPSClassification.OPERATIONAL_REVIEW,
        )
        self.assertEqual(
            classify_integrity(IntegrityEvidence(True, True, (), verification_error=True)),
            ARPSClassification.OPERATIONAL_REVIEW,
        )

    def test_clean_integrity_requires_valid_trust_and_no_findings(self):
        self.assertEqual(
            classify_integrity(IntegrityEvidence(True, True)),
            ARPSClassification.CLEAN,
        )

    def test_license_or_network_failure_never_maps_to_tampering(self):
        for condition in (
            LicenseCondition.UNKNOWN,
            LicenseCondition.INVALID,
            LicenseCondition.EXPIRED,
            LicenseCondition.REVOKED,
            LicenseCondition.TEMPORARY_UNAVAILABLE,
        ):
            with self.subTest(condition=condition):
                self.assertNotEqual(
                    classify_license(condition, cached_lease_valid=False),
                    ARPSClassification.TAMPER_CONFIRMED,
                )
                self.assertEqual(
                    classify_license(condition, cached_lease_valid=False),
                    ARPSClassification.LICENSE_REVIEW,
                )

    def test_temporary_platform_failure_uses_only_valid_cached_lease(self):
        self.assertEqual(
            classify_license(LicenseCondition.TEMPORARY_UNAVAILABLE, cached_lease_valid=True),
            ARPSClassification.OFFLINE_ALLOWED,
        )
        self.assertEqual(
            classify_license(LicenseCondition.OFFLINE_VALID, cached_lease_valid=True),
            ARPSClassification.OFFLINE_ALLOWED,
        )
        self.assertEqual(
            classify_license(LicenseCondition.OFFLINE_VALID, cached_lease_valid=False),
            ARPSClassification.LICENSE_REVIEW,
        )


class ARPSStateMachineTests(unittest.TestCase):
    def test_initial_verification_is_required_before_normal_operation(self):
        machine = ARPSStateMachine()
        self.assertEqual(machine.state, ARPSState.UNVERIFIED)
        self.assertFalse(machine.protected_operations_allowed)
        self.assertEqual(
            machine.transition(ARPSEvent.INITIAL_VERIFICATION_PASSED),
            ARPSState.NORMAL,
        )
        self.assertTrue(machine.protected_operations_allowed)

    def test_temporary_network_loss_never_enters_cleanup(self):
        machine = ARPSStateMachine(ARPSState.NORMAL)
        machine.transition(ARPSEvent.PLATFORM_UNAVAILABLE_WITH_VALID_LEASE)
        self.assertEqual(machine.state, ARPSState.OFFLINE_LEASE)
        self.assertFalse(machine.cleanup_allowed_by_state)
        machine.transition(ARPSEvent.OFFLINE_LEASE_EXPIRED)
        self.assertEqual(machine.state, ARPSState.LICENSE_REVIEW)
        self.assertFalse(machine.cleanup_allowed_by_state)

    def test_license_review_cannot_start_cleanup_or_bypass_license(self):
        machine = ARPSStateMachine(ARPSState.NORMAL)
        machine.transition(ARPSEvent.LICENSE_UNVERIFIABLE)
        self.assertEqual(machine.state, ARPSState.LICENSE_REVIEW)
        with self.assertRaises(InvalidARPSTransition):
            machine.transition(ARPSEvent.CLEANUP_PLAN_VERIFIED)
        with self.assertRaises(InvalidARPSTransition):
            machine.transition(ARPSEvent.RECOVERY_CHALLENGE_ISSUED)

    def test_trust_failure_requires_review_and_cannot_start_cleanup(self):
        machine = ARPSStateMachine(ARPSState.NORMAL)
        machine.transition(ARPSEvent.TRUST_UNVERIFIABLE)
        self.assertEqual(machine.state, ARPSState.TRUST_REVIEW)
        with self.assertRaises(InvalidARPSTransition):
            machine.transition(ARPSEvent.CLEANUP_PLAN_VERIFIED)

    def test_confirmed_tamper_requires_lockdown_before_cleanup(self):
        machine = ARPSStateMachine(ARPSState.NORMAL)
        machine.transition(ARPSEvent.SIGNED_MANIFEST_CRITICAL_MISMATCH)
        self.assertEqual(machine.state, ARPSState.TAMPER_CONFIRMED)
        self.assertFalse(machine.cleanup_allowed_by_state)
        machine.transition(ARPSEvent.LOCKDOWN_APPLIED)
        self.assertEqual(machine.state, ARPSState.LOCKDOWN)
        machine.transition(ARPSEvent.CLEANUP_PLAN_VERIFIED)
        self.assertEqual(machine.state, ARPSState.CLEANUP_PENDING)
        self.assertTrue(machine.cleanup_allowed_by_state)
        machine.transition(ARPSEvent.CLEANUP_COMPLETED)
        self.assertEqual(machine.state, ARPSState.LOCKDOWN)
        self.assertFalse(machine.protected_operations_allowed)

    def test_recovery_requires_challenge_and_keeps_license_gate(self):
        machine = ARPSStateMachine(ARPSState.NORMAL)
        machine.transition(ARPSEvent.SIGNED_MANIFEST_CRITICAL_MISMATCH)
        machine.transition(ARPSEvent.LOCKDOWN_APPLIED)
        machine.transition(ARPSEvent.RECOVERY_CHALLENGE_ISSUED)
        self.assertEqual(machine.state, ARPSState.RECOVERY_PENDING)
        self.assertTrue(machine.recovery_authorization_required)
        machine.transition(ARPSEvent.RECOVERY_ACTIONS_COMPLETED)
        self.assertEqual(machine.state, ARPSState.RECOVERED_LICENSE_REQUIRED)
        self.assertFalse(machine.protected_operations_allowed)
        machine.transition(ARPSEvent.POST_RECOVERY_LICENSE_INVALID)
        self.assertEqual(machine.state, ARPSState.LICENSE_REVIEW)
        self.assertFalse(machine.protected_operations_allowed)

    def test_rejected_recovery_returns_to_lockdown(self):
        machine = ARPSStateMachine(ARPSState.NORMAL)
        machine.transition(ARPSEvent.SIGNED_MANIFEST_CRITICAL_MISMATCH)
        machine.transition(ARPSEvent.LOCKDOWN_APPLIED)
        machine.transition(ARPSEvent.RECOVERY_CHALLENGE_ISSUED)
        machine.transition(ARPSEvent.RECOVERY_AUTHORIZATION_REJECTED)
        self.assertEqual(machine.state, ARPSState.LOCKDOWN)

    def test_recovery_cannot_skip_post_recovery_verification(self):
        machine = ARPSStateMachine(ARPSState.NORMAL)
        machine.transition(ARPSEvent.SIGNED_MANIFEST_CRITICAL_MISMATCH)
        machine.transition(ARPSEvent.LOCKDOWN_APPLIED)
        machine.transition(ARPSEvent.RECOVERY_CHALLENGE_ISSUED)
        machine.transition(ARPSEvent.RECOVERY_ACTIONS_COMPLETED)
        with self.assertRaises(InvalidARPSTransition):
            machine.transition(ARPSEvent.INITIAL_VERIFICATION_PASSED)
        self.assertEqual(machine.state, ARPSState.RECOVERED_LICENSE_REQUIRED)

    def test_history_is_immutable_snapshot(self):
        machine = ARPSStateMachine()
        machine.transition(ARPSEvent.INITIAL_VERIFICATION_PASSED)
        history = machine.history
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0], (
            ARPSState.UNVERIFIED,
            ARPSEvent.INITIAL_VERIFICATION_PASSED,
            ARPSState.NORMAL,
        ))


if __name__ == "__main__":
    unittest.main()
