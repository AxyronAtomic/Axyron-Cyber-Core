"""Startup ARPS assessment and safe persistence of protection decisions."""
from __future__ import annotations

from typing import Any

from core.protection.assessment import ARPSAssessment, ARPSAssessor
from core.protection.sqlite_store import ARPSStateStore, _POST_RECOVERY_ASSESSMENT_CAPABILITY
from core.protection.state_machine import ARPSEvent, ARPSClassification, ARPSState


def assess_and_record_startup(
    store: ARPSStateStore,
    assessor: Any,
) -> ARPSAssessment:
    """Reassess trusted evidence and persist only safe, allowed transitions.

    This routine never exits LOCKDOWN, CLEANUP_PENDING or RECOVERY_PENDING.
    Recovery always requires a separate signed administrative authorization.
    """
    if not isinstance(store, ARPSStateStore):
        raise TypeError("store must be an ARPSStateStore")
    if type(assessor) is not ARPSAssessor:
        raise TypeError("assessor must be the trusted ARPSAssessor implementation")
    assessment = assessor.assess()
    if not isinstance(assessment, ARPSAssessment):
        raise TypeError("assessor must return ARPSAssessment")

    state = store.state
    classification = assessment.classification

    if state in {
        ARPSState.LOCKDOWN,
        ARPSState.CLEANUP_PENDING,
        ARPSState.RECOVERY_PENDING,
    }:
        return assessment

    if state is ARPSState.TAMPER_CONFIRMED:
        store.transition(ARPSEvent.LOCKDOWN_APPLIED, expected_state=state)
        return assessment

    if state is ARPSState.UNVERIFIED:
        initial_events = {
            ARPSClassification.CLEAN: ARPSEvent.INITIAL_VERIFICATION_PASSED,
            ARPSClassification.OFFLINE_ALLOWED: ARPSEvent.INITIAL_OFFLINE_LEASE_VALID,
            ARPSClassification.LICENSE_REVIEW: ARPSEvent.INITIAL_LICENSE_REVIEW,
            ARPSClassification.TRUST_REVIEW: ARPSEvent.INITIAL_TRUST_REVIEW,
            ARPSClassification.OPERATIONAL_REVIEW: ARPSEvent.INITIAL_OPERATIONAL_REVIEW,
            ARPSClassification.TAMPER_CONFIRMED: ARPSEvent.INITIAL_TAMPER_CONFIRMED,
        }
        store.transition(initial_events[classification], expected_state=state)
        if classification is ARPSClassification.TAMPER_CONFIRMED:
            store.transition(ARPSEvent.LOCKDOWN_APPLIED, expected_state=ARPSState.TAMPER_CONFIRMED)
        return assessment

    if state is ARPSState.RECOVERED_LICENSE_REQUIRED:
        if classification is ARPSClassification.CLEAN:
            store.transition(
                ARPSEvent.POST_RECOVERY_VERIFICATION_PASSED, expected_state=state,
                _post_recovery_assessment_capability=_POST_RECOVERY_ASSESSMENT_CAPABILITY,
            )
        elif classification is ARPSClassification.LICENSE_REVIEW:
            store.transition(
                ARPSEvent.POST_RECOVERY_LICENSE_INVALID, expected_state=state,
                _post_recovery_assessment_capability=_POST_RECOVERY_ASSESSMENT_CAPABILITY,
            )
        else:
            store.transition(
                ARPSEvent.POST_RECOVERY_INTEGRITY_FAILED, expected_state=state,
                _post_recovery_assessment_capability=_POST_RECOVERY_ASSESSMENT_CAPABILITY,
            )
        return assessment

    if classification is ARPSClassification.TAMPER_CONFIRMED:
        store.transition(ARPSEvent.SIGNED_MANIFEST_CRITICAL_MISMATCH, expected_state=state)
        store.transition(ARPSEvent.LOCKDOWN_APPLIED, expected_state=ARPSState.TAMPER_CONFIRMED)
    elif state in {ARPSState.NORMAL, ARPSState.OFFLINE_LEASE, ARPSState.RECOVERED}:
        if classification is ARPSClassification.LICENSE_REVIEW:
            event = (
                ARPSEvent.OFFLINE_LEASE_EXPIRED
                if state is ARPSState.OFFLINE_LEASE
                else ARPSEvent.LICENSE_UNVERIFIABLE
            )
            store.transition(event, expected_state=state)
        elif classification is ARPSClassification.TRUST_REVIEW:
            store.transition(ARPSEvent.TRUST_UNVERIFIABLE, expected_state=state)
        elif classification is ARPSClassification.OPERATIONAL_REVIEW:
            store.transition(ARPSEvent.OPERATIONAL_FAILURE, expected_state=state)
        elif classification is ARPSClassification.OFFLINE_ALLOWED and state is not ARPSState.OFFLINE_LEASE:
            store.transition(ARPSEvent.PLATFORM_UNAVAILABLE_WITH_VALID_LEASE, expected_state=state)
        elif classification is ARPSClassification.CLEAN and state is ARPSState.OFFLINE_LEASE:
            store.transition(ARPSEvent.PLATFORM_RESTORED_LICENSE_VALID, expected_state=state)
    elif state is ARPSState.LICENSE_REVIEW:
        if classification is ARPSClassification.CLEAN:
            store.transition(ARPSEvent.LICENSE_RESTORED_AND_INTEGRITY_CLEAN, expected_state=state)
        elif classification is ARPSClassification.TAMPER_CONFIRMED:
            store.transition(ARPSEvent.SIGNED_MANIFEST_CRITICAL_MISMATCH, expected_state=state)
            store.transition(ARPSEvent.LOCKDOWN_APPLIED, expected_state=ARPSState.TAMPER_CONFIRMED)
    elif state is ARPSState.TRUST_REVIEW:
        if classification is ARPSClassification.CLEAN:
            store.transition(ARPSEvent.TRUST_RESTORED_AND_INTEGRITY_CLEAN, expected_state=state)
        elif classification is ARPSClassification.TAMPER_CONFIRMED:
            store.transition(ARPSEvent.SIGNED_MANIFEST_CRITICAL_MISMATCH, expected_state=state)
            store.transition(ARPSEvent.LOCKDOWN_APPLIED, expected_state=ARPSState.TAMPER_CONFIRMED)
    elif state is ARPSState.OPERATIONAL_REVIEW:
        if classification is ARPSClassification.CLEAN:
            store.transition(ARPSEvent.INITIAL_VERIFICATION_PASSED, expected_state=state)
        elif classification is ARPSClassification.OFFLINE_ALLOWED:
            store.transition(ARPSEvent.INITIAL_OFFLINE_LEASE_VALID, expected_state=state)
        elif classification is ARPSClassification.LICENSE_REVIEW:
            store.transition(ARPSEvent.INITIAL_LICENSE_REVIEW, expected_state=state)
        elif classification is ARPSClassification.TRUST_REVIEW:
            store.transition(ARPSEvent.INITIAL_TRUST_REVIEW, expected_state=state)
        elif classification is ARPSClassification.TAMPER_CONFIRMED:
            store.transition(ARPSEvent.SIGNED_MANIFEST_CRITICAL_MISMATCH, expected_state=state)
            store.transition(ARPSEvent.LOCKDOWN_APPLIED, expected_state=ARPSState.TAMPER_CONFIRMED)
    return assessment
