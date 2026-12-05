"""Fail-closed ARPS event classification and state transitions.

This module is a pure decision contract. It does not delete files, change
services, persist state, grant licenses, or authorize recovery by itself.
Those side effects require separate guarded components and durable storage.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class ARPSState(str, Enum):
    UNVERIFIED = "unverified"
    NORMAL = "normal"
    OFFLINE_LEASE = "offline_lease"
    LICENSE_REVIEW = "license_review"
    TRUST_REVIEW = "trust_review"
    OPERATIONAL_REVIEW = "operational_review"
    TAMPER_CONFIRMED = "tamper_confirmed"
    LOCKDOWN = "lockdown"
    CLEANUP_PENDING = "cleanup_pending"
    RECOVERY_PENDING = "recovery_pending"
    RECOVERED_LICENSE_REQUIRED = "recovered_license_required"
    RECOVERED = "recovered"


class ARPSEvent(str, Enum):
    INITIAL_VERIFICATION_PASSED = "initial_verification_passed"
    INITIAL_OFFLINE_LEASE_VALID = "initial_offline_lease_valid"
    INITIAL_LICENSE_REVIEW = "initial_license_review"
    INITIAL_TRUST_REVIEW = "initial_trust_review"
    INITIAL_OPERATIONAL_REVIEW = "initial_operational_review"
    INITIAL_TAMPER_CONFIRMED = "initial_tamper_confirmed"
    PLATFORM_UNAVAILABLE_WITH_VALID_LEASE = "platform_unavailable_with_valid_lease"
    PLATFORM_RESTORED_LICENSE_VALID = "platform_restored_license_valid"
    OFFLINE_LEASE_EXPIRED = "offline_lease_expired"
    LICENSE_UNVERIFIABLE = "license_unverifiable"
    LICENSE_RESTORED_AND_INTEGRITY_CLEAN = "license_restored_and_integrity_clean"
    TRUST_UNVERIFIABLE = "trust_unverifiable"
    TRUST_RESTORED_AND_INTEGRITY_CLEAN = "trust_restored_and_integrity_clean"
    OPERATIONAL_FAILURE = "operational_failure"
    SIGNED_MANIFEST_CRITICAL_MISMATCH = "signed_manifest_critical_mismatch"
    LOCKDOWN_APPLIED = "lockdown_applied"
    CLEANUP_PLAN_VERIFIED = "cleanup_plan_verified"
    CLEANUP_COMPLETED = "cleanup_completed"
    RECOVERY_CHALLENGE_ISSUED = "recovery_challenge_issued"
    RECOVERY_AUTHORIZATION_REJECTED = "recovery_authorization_rejected"
    RECOVERY_ACTIONS_COMPLETED = "recovery_actions_completed"
    POST_RECOVERY_VERIFICATION_PASSED = "post_recovery_verification_passed"
    POST_RECOVERY_LICENSE_INVALID = "post_recovery_license_invalid"
    POST_RECOVERY_INTEGRITY_FAILED = "post_recovery_integrity_failed"


class ARPSClassification(str, Enum):
    CLEAN = "clean"
    OFFLINE_ALLOWED = "offline_allowed"
    LICENSE_REVIEW = "license_review"
    TRUST_REVIEW = "trust_review"
    OPERATIONAL_REVIEW = "operational_review"
    TAMPER_CONFIRMED = "tamper_confirmed"


class LicenseCondition(str, Enum):
    VALID = "valid"
    OFFLINE_VALID = "offline_valid"
    TEMPORARY_UNAVAILABLE = "temporary_unavailable"
    UNKNOWN = "unknown"
    INVALID = "invalid"
    EXPIRED = "expired"
    REVOKED = "revoked"


@dataclass(frozen=True, slots=True)
class IntegrityEvidence:
    """Evidence returned by an independently trusted integrity verification."""

    trust_anchor_valid: bool | None
    manifest_signature_valid: bool | None
    findings: tuple[str, ...] = ()
    verification_error: bool = False

    def __post_init__(self) -> None:
        for name, value in (
            ("trust_anchor_valid", self.trust_anchor_valid),
            ("manifest_signature_valid", self.manifest_signature_valid),
            ("verification_error", self.verification_error),
        ):
            if value is not None and not isinstance(value, bool):
                raise TypeError(f"{name} must be bool or None")
        if not isinstance(self.findings, tuple) or any(
            not isinstance(item, str) or not item.strip() for item in self.findings
        ):
            raise TypeError("findings must be a tuple of non-empty strings")


_CONFIRMED_TAMPER_FINDINGS = frozenset({
    "HASH_MISMATCH",
    "CRITICAL_FILE_MISSING",
})


def classify_integrity(evidence: IntegrityEvidence) -> ARPSClassification:
    """Classify integrity evidence without treating trust failure as tampering.

    A confirmed tamper decision requires both the trust anchor and the signed
    manifest to be valid, plus at least one known critical-file mismatch.
    Unknown trust, invalid signatures and operational errors never authorize
    cleanup.
    """
    if not isinstance(evidence, IntegrityEvidence):
        raise TypeError("evidence must be IntegrityEvidence")
    if evidence.verification_error:
        return ARPSClassification.OPERATIONAL_REVIEW
    if evidence.trust_anchor_valid is not True or evidence.manifest_signature_valid is not True:
        return ARPSClassification.TRUST_REVIEW
    if not evidence.findings:
        return ARPSClassification.CLEAN
    if all(item in _CONFIRMED_TAMPER_FINDINGS for item in evidence.findings):
        return ARPSClassification.TAMPER_CONFIRMED
    return ARPSClassification.OPERATIONAL_REVIEW


def classify_license(
    condition: LicenseCondition,
    *,
    cached_lease_valid: bool = False,
) -> ARPSClassification:
    """Classify license/network state; license failures never mean tampering."""
    if not isinstance(condition, LicenseCondition):
        raise TypeError("condition must be LicenseCondition")
    if not isinstance(cached_lease_valid, bool):
        raise TypeError("cached_lease_valid must be boolean")
    if condition is LicenseCondition.VALID:
        return ARPSClassification.CLEAN
    if condition is LicenseCondition.OFFLINE_VALID:
        return ARPSClassification.OFFLINE_ALLOWED if cached_lease_valid else ARPSClassification.LICENSE_REVIEW
    if condition is LicenseCondition.TEMPORARY_UNAVAILABLE:
        return ARPSClassification.OFFLINE_ALLOWED if cached_lease_valid else ARPSClassification.LICENSE_REVIEW
    return ARPSClassification.LICENSE_REVIEW


class InvalidARPSTransition(ValueError):
    """Raised when an event would bypass an ARPS security gate."""


_TRANSITIONS: dict[ARPSState, dict[ARPSEvent, ARPSState]] = {
    ARPSState.UNVERIFIED: {
        ARPSEvent.INITIAL_VERIFICATION_PASSED: ARPSState.NORMAL,
        ARPSEvent.INITIAL_OFFLINE_LEASE_VALID: ARPSState.OFFLINE_LEASE,
        ARPSEvent.INITIAL_LICENSE_REVIEW: ARPSState.LICENSE_REVIEW,
        ARPSEvent.INITIAL_TRUST_REVIEW: ARPSState.TRUST_REVIEW,
        ARPSEvent.INITIAL_OPERATIONAL_REVIEW: ARPSState.OPERATIONAL_REVIEW,
        ARPSEvent.INITIAL_TAMPER_CONFIRMED: ARPSState.TAMPER_CONFIRMED,
    },
    ARPSState.NORMAL: {
        ARPSEvent.PLATFORM_UNAVAILABLE_WITH_VALID_LEASE: ARPSState.OFFLINE_LEASE,
        ARPSEvent.LICENSE_UNVERIFIABLE: ARPSState.LICENSE_REVIEW,
        ARPSEvent.TRUST_UNVERIFIABLE: ARPSState.TRUST_REVIEW,
        ARPSEvent.OPERATIONAL_FAILURE: ARPSState.OPERATIONAL_REVIEW,
        ARPSEvent.SIGNED_MANIFEST_CRITICAL_MISMATCH: ARPSState.TAMPER_CONFIRMED,
    },
    ARPSState.OFFLINE_LEASE: {
        ARPSEvent.PLATFORM_RESTORED_LICENSE_VALID: ARPSState.NORMAL,
        ARPSEvent.OFFLINE_LEASE_EXPIRED: ARPSState.LICENSE_REVIEW,
        ARPSEvent.LICENSE_UNVERIFIABLE: ARPSState.LICENSE_REVIEW,
        ARPSEvent.TRUST_UNVERIFIABLE: ARPSState.TRUST_REVIEW,
        ARPSEvent.OPERATIONAL_FAILURE: ARPSState.OPERATIONAL_REVIEW,
        ARPSEvent.SIGNED_MANIFEST_CRITICAL_MISMATCH: ARPSState.TAMPER_CONFIRMED,
    },
    ARPSState.LICENSE_REVIEW: {
        ARPSEvent.LICENSE_RESTORED_AND_INTEGRITY_CLEAN: ARPSState.NORMAL,
        ARPSEvent.TRUST_UNVERIFIABLE: ARPSState.TRUST_REVIEW,
        ARPSEvent.OPERATIONAL_FAILURE: ARPSState.OPERATIONAL_REVIEW,
        ARPSEvent.SIGNED_MANIFEST_CRITICAL_MISMATCH: ARPSState.TAMPER_CONFIRMED,
    },
    ARPSState.TRUST_REVIEW: {
        ARPSEvent.TRUST_RESTORED_AND_INTEGRITY_CLEAN: ARPSState.NORMAL,
        ARPSEvent.OPERATIONAL_FAILURE: ARPSState.OPERATIONAL_REVIEW,
        ARPSEvent.SIGNED_MANIFEST_CRITICAL_MISMATCH: ARPSState.TAMPER_CONFIRMED,
    },
    ARPSState.OPERATIONAL_REVIEW: {
        ARPSEvent.INITIAL_VERIFICATION_PASSED: ARPSState.NORMAL,
        ARPSEvent.INITIAL_OFFLINE_LEASE_VALID: ARPSState.OFFLINE_LEASE,
        ARPSEvent.INITIAL_LICENSE_REVIEW: ARPSState.LICENSE_REVIEW,
        ARPSEvent.INITIAL_TRUST_REVIEW: ARPSState.TRUST_REVIEW,
        ARPSEvent.SIGNED_MANIFEST_CRITICAL_MISMATCH: ARPSState.TAMPER_CONFIRMED,
    },
    ARPSState.TAMPER_CONFIRMED: {
        ARPSEvent.LOCKDOWN_APPLIED: ARPSState.LOCKDOWN,
    },
    ARPSState.LOCKDOWN: {
        ARPSEvent.CLEANUP_PLAN_VERIFIED: ARPSState.CLEANUP_PENDING,
        ARPSEvent.RECOVERY_CHALLENGE_ISSUED: ARPSState.RECOVERY_PENDING,
    },
    ARPSState.CLEANUP_PENDING: {
        ARPSEvent.CLEANUP_COMPLETED: ARPSState.LOCKDOWN,
        ARPSEvent.RECOVERY_CHALLENGE_ISSUED: ARPSState.RECOVERY_PENDING,
    },
    ARPSState.RECOVERY_PENDING: {
        ARPSEvent.RECOVERY_AUTHORIZATION_REJECTED: ARPSState.LOCKDOWN,
        ARPSEvent.RECOVERY_ACTIONS_COMPLETED: ARPSState.RECOVERED_LICENSE_REQUIRED,
    },
    ARPSState.RECOVERED_LICENSE_REQUIRED: {
        ARPSEvent.POST_RECOVERY_VERIFICATION_PASSED: ARPSState.RECOVERED,
        ARPSEvent.POST_RECOVERY_LICENSE_INVALID: ARPSState.LICENSE_REVIEW,
        ARPSEvent.POST_RECOVERY_INTEGRITY_FAILED: ARPSState.LOCKDOWN,
    },
    ARPSState.RECOVERED: {
        ARPSEvent.PLATFORM_UNAVAILABLE_WITH_VALID_LEASE: ARPSState.OFFLINE_LEASE,
        ARPSEvent.LICENSE_UNVERIFIABLE: ARPSState.LICENSE_REVIEW,
        ARPSEvent.TRUST_UNVERIFIABLE: ARPSState.TRUST_REVIEW,
        ARPSEvent.OPERATIONAL_FAILURE: ARPSState.OPERATIONAL_REVIEW,
        ARPSEvent.SIGNED_MANIFEST_CRITICAL_MISMATCH: ARPSState.TAMPER_CONFIRMED,
    },
}


class ARPSStateMachine:
    """Small fail-closed state machine; persistence and side effects are external."""

    def __init__(self, initial_state: ARPSState = ARPSState.UNVERIFIED) -> None:
        if not isinstance(initial_state, ARPSState):
            raise TypeError("initial_state must be ARPSState")
        self._state = initial_state
        self._history: list[tuple[ARPSState, ARPSEvent, ARPSState]] = []

    @property
    def state(self) -> ARPSState:
        return self._state

    @property
    def history(self) -> tuple[tuple[ARPSState, ARPSEvent, ARPSState], ...]:
        return tuple(self._history)

    @property
    def protected_operations_allowed(self) -> bool:
        return self._state in {ARPSState.NORMAL, ARPSState.OFFLINE_LEASE, ARPSState.RECOVERED}

    @property
    def cleanup_allowed_by_state(self) -> bool:
        # This only indicates that the state machine reached the cleanup gate.
        # A separate signed ownership inventory and executor are still required.
        return self._state is ARPSState.CLEANUP_PENDING

    @property
    def recovery_authorization_required(self) -> bool:
        return self._state is ARPSState.RECOVERY_PENDING

    def transition(self, event: ARPSEvent) -> ARPSState:
        if not isinstance(event, ARPSEvent):
            raise TypeError("event must be ARPSEvent")
        target = _TRANSITIONS.get(self._state, {}).get(event)
        if target is None:
            raise InvalidARPSTransition(
                f"event {event.value!r} is not allowed from state {self._state.value!r}"
            )
        previous = self._state
        self._state = target
        self._history.append((previous, event, target))
        return target
