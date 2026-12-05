"""Fail-closed authorization gate for ARPS recovery.

This component authenticates administrative authority and binds it to the
persisted RECOVERY_PENDING state. It does not execute cleanup, restore files,
restart services, or mark recovery complete.
"""
from __future__ import annotations

from datetime import datetime
import re

from core.protection.cleanup_plan import ARPSCleanupAction, ARPSCleanupPlan
from core.protection.recovery_authority import (
    RecoveryAuthorizationVerifier,
    VerifiedRecoveryAuthorization,
)
from core.protection.recovery_keyring import RecoveryKeyringVersionStore, RecoveryKeyringVerifier
from core.protection.recovery_journal import RecoveryExecutionJournal, RecoveryJournalError, RecoveryJournalSnapshot
from core.protection.recovery_store import RecoveryChallengeStore
from core.protection.sqlite_store import ARPSStateStore, _RECOVERY_COMPLETION_CAPABILITY
from core.protection.state_machine import ARPSEvent, ARPSState


class RecoveryManagerError(RuntimeError):
    """Raised when the persisted ARPS state cannot authorize recovery."""


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class RecoveryManager:
    """Verify signed recovery authority against current durable ARPS state."""

    def __init__(
        self,
        *,
        state_store: ARPSStateStore,
        challenge_store: RecoveryChallengeStore,
        keyring_version_store: RecoveryKeyringVersionStore,
        authorization_verifier: RecoveryAuthorizationVerifier | None = None,
    ) -> None:
        if not isinstance(state_store, ARPSStateStore):
            raise TypeError("state_store must be an ARPSStateStore")
        if not isinstance(challenge_store, RecoveryChallengeStore):
            raise TypeError("challenge_store must be a RecoveryChallengeStore")
        if not isinstance(keyring_version_store, RecoveryKeyringVersionStore):
            raise TypeError("keyring_version_store must be a RecoveryKeyringVersionStore")
        selected = authorization_verifier or RecoveryAuthorizationVerifier()
        if not isinstance(selected, RecoveryAuthorizationVerifier):
            raise TypeError("authorization_verifier must be a RecoveryAuthorizationVerifier")
        self._state_store = state_store
        self._challenge_store = challenge_store
        self._keyring_version_store = keyring_version_store
        self._authorization_verifier = selected
        self._keyring_verifier = RecoveryKeyringVerifier()

    def resolve_release_key(
        self,
        keyring_document: str | bytes,
        *,
        root_public_key: bytes | str,
        key_id: str,
        now: datetime | None = None,
    ) -> bytes:
        """Resolve a dedicated release-signing key from the root-signed keyring."""
        if not isinstance(key_id, str) or not key_id.strip():
            raise RecoveryManagerError("release signing key ID is required")
        try:
            trusted = self._keyring_verifier.verify_and_accept(
                keyring_document,
                root_public_key=root_public_key,
                version_store=self._keyring_version_store,
                now=now,
            )
        except Exception:
            raise RecoveryManagerError("root-signed recovery keyring is invalid") from None
        selected = trusted.get(key_id)
        if selected is None or getattr(selected, "purpose", "recovery_admin") != "release_signing":
            raise RecoveryManagerError("keyring does not contain this dedicated release-signing key")
        material = selected.public_key
        if not isinstance(material, bytes) or len(material) != 32:
            raise RecoveryManagerError("trusted release-signing key material is invalid")
        return material

    def authorize_plan(
        self,
        plan: ARPSCleanupPlan,
        authorization_document: str | bytes,
        *,
        keyring_document: str | bytes,
        root_public_key: bytes | str,
        expected_release_digest: str | None = None,
        now: datetime | None = None,
    ) -> VerifiedRecoveryAuthorization:
        """Authorize only the exact verified plan bound to the current ARPS snapshot.

        This method is still a gate, not an executor. The caller must not
        perform filesystem operations merely because this method returned.
        """
        if not isinstance(plan, ARPSCleanupPlan) or not plan.verify_digest():
            raise RecoveryManagerError("cleanup plan is malformed or its digest is invalid")
        if not plan.items:
            raise RecoveryManagerError("empty cleanup plans cannot be authorized")
        try:
            snapshot = self._state_store.snapshot()
        except Exception:
            raise RecoveryManagerError("persisted ARPS state could not be verified") from None
        state, sequence, digest = snapshot
        if state is not ARPSState.RECOVERY_PENDING:
            raise RecoveryManagerError("ARPS must be RECOVERY_PENDING before plan authorization")
        if plan.state_sequence != sequence or plan.state_digest != digest:
            raise RecoveryManagerError("cleanup plan is not bound to the current ARPS snapshot")
        required_actions = set()
        for item in plan.items:
            if item.action is ARPSCleanupAction.QUARANTINE_MISMATCHED_FILE:
                required_actions.add("quarantine_manifest_owned_component")
            elif item.action is ARPSCleanupAction.RESTORE_MISSING_FILE:
                required_actions.update({"restore_manifest_owned_component", "restore_signed_release"})
            else:
                raise RecoveryManagerError("cleanup plan contains an unsupported action")
        requires_release = any(
            item.action is ARPSCleanupAction.RESTORE_MISSING_FILE for item in plan.items
        )
        if requires_release and expected_release_digest is None:
            raise RecoveryManagerError("signed release digest is required for missing-file restoration")
        allowed_actions = required_actions | {"revalidate_installation"}

        # Verify scope before consuming the one-time challenge. The preflight
        # is read-only (including the keyring anti-rollback cache); consume()
        # repeats cryptographic validation atomically after all scope checks.
        try:
            preverified = self._challenge_store.verify_pending_with_keyring(
                authorization_document,
                verifier=self._authorization_verifier,
                keyring_document=keyring_document,
                root_public_key=root_public_key,
                version_store=self._keyring_version_store,
                now=now,
            )
        except Exception:
            raise RecoveryManagerError("signed recovery authorization failed preflight verification") from None
        if preverified.recovery_sequence != sequence or preverified.target_plan_digest != plan.digest:
            raise RecoveryManagerError("authorization is not bound to the exact recovery plan snapshot")
        if expected_release_digest is not None and preverified.target_release_digest != expected_release_digest:
            raise RecoveryManagerError("authorization is not bound to the exact signed release")
        if not required_actions.issubset(set(preverified.actions)):
            raise RecoveryManagerError("authorization does not cover every cleanup plan action")
        if not set(preverified.actions).issubset(allowed_actions):
            raise RecoveryManagerError("authorization includes actions outside this cleanup plan")

        return self.authorize(
            authorization_document,
            keyring_document=keyring_document,
            root_public_key=root_public_key,
            expected_plan_digest=plan.digest,
            expected_release_digest=expected_release_digest,
            now=now,
        )

    def resume_authorization(
        self,
        plan: ARPSCleanupPlan,
        authorization_document: str | bytes,
        *,
        keyring_document: str | bytes,
        root_public_key: bytes | str,
        expected_release_digest: str | None = None,
        now: datetime | None = None,
    ) -> VerifiedRecoveryAuthorization:
        """Re-verify the exact already-consumed authority for crash resumption.

        This does not consume a second nonce. The original authorization must
        still be within its signed validity window and its persisted challenge
        digest must match the supplied signed document.
        """
        if not isinstance(plan, ARPSCleanupPlan) or not plan.verify_digest() or not plan.items:
            raise RecoveryManagerError("cleanup plan is malformed or its digest is invalid")
        try:
            before = self._state_store.snapshot()
        except Exception:
            raise RecoveryManagerError("persisted ARPS state could not be verified") from None
        state, sequence, digest = before
        if state is not ARPSState.RECOVERY_PENDING:
            raise RecoveryManagerError("ARPS must remain RECOVERY_PENDING to resume recovery")
        if plan.state_sequence != sequence or plan.state_digest != digest:
            raise RecoveryManagerError("recovery plan is no longer bound to the current ARPS snapshot")
        try:
            authorization = self._challenge_store.verify_consumed_with_keyring(
                authorization_document,
                verifier=self._authorization_verifier,
                keyring_document=keyring_document,
                root_public_key=root_public_key,
                version_store=self._keyring_version_store,
                now=now,
            )
        except Exception:
            raise RecoveryManagerError("previously consumed recovery authorization cannot be resumed") from None
        if authorization.recovery_sequence != sequence or authorization.target_plan_digest != plan.digest:
            raise RecoveryManagerError("consumed authorization is not bound to this exact recovery plan")
        if expected_release_digest is not None and authorization.target_release_digest != expected_release_digest:
            raise RecoveryManagerError("consumed authorization is not bound to the exact signed release")
        if expected_release_digest is None and any(
            item.action is ARPSCleanupAction.RESTORE_MISSING_FILE for item in plan.items
        ):
            raise RecoveryManagerError("signed release digest is required for missing-file restoration")
        required_actions = set()
        for item in plan.items:
            if item.action is ARPSCleanupAction.QUARANTINE_MISMATCHED_FILE:
                required_actions.add("quarantine_manifest_owned_component")
            elif item.action is ARPSCleanupAction.RESTORE_MISSING_FILE:
                required_actions.update({"restore_manifest_owned_component", "restore_signed_release"})
            else:
                raise RecoveryManagerError("cleanup plan contains an unsupported action")
        allowed_actions = required_actions | {"revalidate_installation"}
        if not required_actions.issubset(set(authorization.actions)):
            raise RecoveryManagerError("consumed authorization does not cover every plan action")
        if not set(authorization.actions).issubset(allowed_actions):
            raise RecoveryManagerError("consumed authorization includes actions outside this plan")
        try:
            after = self._state_store.snapshot()
        except Exception:
            raise RecoveryManagerError("ARPS state became unverifiable during resume authorization") from None
        if after != before:
            raise RecoveryManagerError("ARPS state changed during resume authorization")
        return authorization

    def authorize_and_journal_plan(
        self,
        plan: ARPSCleanupPlan,
        authorization_document: str | bytes,
        *,
        keyring_document: str | bytes,
        root_public_key: bytes | str,
        journal: RecoveryExecutionJournal,
        expected_release_digest: str | None = None,
        now: datetime | None = None,
    ) -> tuple[VerifiedRecoveryAuthorization, RecoveryJournalSnapshot]:
        """Authorize the exact plan and persist its journal before any executor exists.

        If journal persistence fails after nonce consumption, the authorization
        remains consumed. This intentionally fails closed; no filesystem action
        is performed by this method.
        """
        if not isinstance(journal, RecoveryExecutionJournal):
            raise TypeError("journal must be a RecoveryExecutionJournal")
        authorization = self.authorize_plan(
            plan,
            authorization_document,
            keyring_document=keyring_document,
            root_public_key=root_public_key,
            expected_release_digest=expected_release_digest,
            now=now,
        )
        try:
            snapshot = journal.prepare(plan, authorization, now=now)
        except Exception:
            raise RecoveryManagerError("authorized plan could not be durably journaled") from None
        return authorization, snapshot

    def resume_or_renew_authorization(
        self,
        plan: ARPSCleanupPlan,
        authorization_document: str | bytes,
        *,
        keyring_document: str | bytes,
        root_public_key: bytes | str,
        journal: RecoveryExecutionJournal,
        expected_release_digest: str | None = None,
        now: datetime | None = None,
    ) -> tuple[VerifiedRecoveryAuthorization, RecoveryJournalSnapshot]:
        """Resume with the latest authority or consume a fresh scoped renewal."""
        if not isinstance(journal, RecoveryExecutionJournal):
            raise TypeError("journal must be a RecoveryExecutionJournal")
        try:
            authorization = self.resume_authorization(
                plan, authorization_document,
                keyring_document=keyring_document,
                root_public_key=root_public_key,
                expected_release_digest=expected_release_digest,
                now=now,
            )
        except RecoveryManagerError:
            authorization = None
        if authorization is not None:
            snapshot = journal.snapshot(plan.plan_id)
            history = journal.authorization_history(plan.plan_id)
            if not history:
                # Backward compatibility: legacy journals did not persist the
                # signed claims, so they may resume only with their exact
                # original, still-valid authorization and never be renewed.
                if snapshot.authorization_digest != authorization.payload_sha256:
                    raise RecoveryManagerError("legacy journal cannot verify this recovery authorization")
                return authorization, snapshot
            if authorization.payload_sha256 != history[-1].get("payload_sha256"):
                raise RecoveryManagerError("resumed authority is not the latest journaled authorization")
            return authorization, snapshot

        # A consumed or expired challenge cannot be renewed. Check the
        # existing journal before consuming a fresh nonce so legacy journals
        # and premature renewals fail without burning another challenge.
        try:
            history = journal.authorization_history(plan.plan_id)
            latest_expiry = datetime.fromisoformat(str(history[-1]["expires_at"]))
        except Exception:
            raise RecoveryManagerError("journal lacks a verifiable authorization history for renewal") from None
        current = now or datetime.now(latest_expiry.tzinfo)
        if current.tzinfo is None or current.utcoffset() is None:
            raise RecoveryManagerError("renewal time must be timezone-aware")
        if current.astimezone(latest_expiry.tzinfo) < latest_expiry:
            raise RecoveryManagerError("previous recovery authority has not expired; renewal is premature")
        try:
            preverified = self._challenge_store.verify_pending_with_keyring(
                authorization_document,
                verifier=self._authorization_verifier,
                keyring_document=keyring_document,
                root_public_key=root_public_key,
                version_store=self._keyring_version_store,
                now=now,
            )
        except Exception:
            raise RecoveryManagerError("renewed recovery authority failed read-only challenge verification") from None
        original = history[0]
        stable_fields = (
            "device_id", "installation_id", "incident_id",
            "recovery_sequence", "target_plan_digest", "target_release_digest",
        )
        candidate = {
            "device_id": preverified.device_id,
            "installation_id": preverified.installation_id,
            "incident_id": preverified.incident_id,
            "recovery_sequence": preverified.recovery_sequence,
            "target_plan_digest": preverified.target_plan_digest,
            "target_release_digest": preverified.target_release_digest,
        }
        if any(candidate[field] != original.get(field) for field in stable_fields):
            raise RecoveryManagerError("renewed authority changes the original recovery identity or signed release")
        required_scope = set()
        for item in plan.items:
            if item.action is ARPSCleanupAction.QUARANTINE_MISMATCHED_FILE:
                required_scope.add("quarantine_manifest_owned_component")
            elif item.action is ARPSCleanupAction.RESTORE_MISSING_FILE:
                required_scope.update({"restore_manifest_owned_component", "restore_signed_release"})
            else:
                raise RecoveryManagerError("renewal plan contains an unsupported action")
        if (
            not required_scope.issubset(set(preverified.actions))
            or not set(preverified.actions).issubset(required_scope | {"revalidate_installation"})
            or (
                expected_release_digest is not None
                and preverified.target_release_digest != expected_release_digest
            )
        ):
            raise RecoveryManagerError("renewed authority changes the original recovery action scope")
        if (
            preverified.nonce in {record.get("nonce") for record in history}
            or preverified.payload_sha256 in {record.get("payload_sha256") for record in history}
            or preverified.issued_at < latest_expiry
        ):
            raise RecoveryManagerError("renewed authority reuses identity or predates previous expiry")
        authorization = self.authorize_plan(
            plan, authorization_document,
            keyring_document=keyring_document,
            root_public_key=root_public_key,
            expected_release_digest=expected_release_digest,
            now=now,
        )
        try:
            snapshot = journal.record_authorization_renewal(
                plan.plan_id, authorization, now=now,
            )
        except Exception:
            # The new nonce remains consumed; no filesystem action follows.
            raise RecoveryManagerError("renewed authority could not be linked to the original recovery journal") from None
        return authorization, snapshot

    def complete_recovery_actions(
        self,
        plan: ARPSCleanupPlan,
        *,
        journal: RecoveryExecutionJournal,
    ) -> ARPSState:
        """Move to license-required only after every planned action is verified.

        This is a completion gate, not the final recovery decision: the system
        remains restricted until independent post-recovery integrity and
        license verification drive the next ARPS transition.
        """
        if not isinstance(plan, ARPSCleanupPlan) or not plan.verify_digest() or not plan.items:
            raise RecoveryManagerError("recovery completion plan is malformed or empty")
        if not isinstance(journal, RecoveryExecutionJournal):
            raise TypeError("journal must be a RecoveryExecutionJournal")
        try:
            before = self._state_store.snapshot()
            if before != (ARPSState.RECOVERY_PENDING, plan.state_sequence, plan.state_digest):
                raise RecoveryManagerError("ARPS state is not bound to this exact recovery plan")
            journal.verify()
            snapshot = journal.snapshot(plan.plan_id)
            if (
                snapshot.plan_digest != plan.digest
                or snapshot.state_sequence != plan.state_sequence
                or snapshot.state_digest != plan.state_digest
                or not snapshot.authorization_digest
                or snapshot.status != "verified"
                or len(snapshot.actions) != len(plan.items)
            ):
                raise RecoveryManagerError("recovery journal is not a fully verified record of this plan")
            for index, (action, item) in enumerate(zip(snapshot.actions, plan.items)):
                if (
                    action.index != index
                    or action.relative_path != item.relative_path
                    or action.action != item.action.value
                    or action.status != "verified"
                    or action.expected_sha256 != item.expected_sha256
                ):
                    raise RecoveryManagerError("every recovery action must match the plan and be verified")
                if item.action is ARPSCleanupAction.QUARANTINE_MISMATCHED_FILE:
                    if action.actual_sha256 != item.actual_sha256:
                        raise RecoveryManagerError("quarantine journal digest differs from the observed plan digest")
                elif item.action is ARPSCleanupAction.RESTORE_MISSING_FILE:
                    identity = journal.restored_identity(plan.plan_id, index)
                    if (
                        identity is None
                        or identity.get("sha256") != item.expected_sha256
                        or type(identity.get("device")) is not int
                        or type(identity.get("inode")) is not int
                    ):
                        raise RecoveryManagerError("restored component lacks its verified inode identity")
                else:
                    raise RecoveryManagerError("recovery plan contains an unsupported action")
            if self._state_store.snapshot() != before:
                raise RecoveryManagerError("ARPS state changed during recovery completion checks")
            return self._state_store.transition(
                ARPSEvent.RECOVERY_ACTIONS_COMPLETED,
                expected_state=ARPSState.RECOVERY_PENDING,
                event_id=f"recovery-complete:{plan.plan_id}",
                _recovery_completion_capability=_RECOVERY_COMPLETION_CAPABILITY,
            )
        except RecoveryManagerError:
            raise
        except Exception:
            raise RecoveryManagerError("recovery completion gate failed closed") from None

    def authorize_rollback(
        self, plan: ARPSCleanupPlan, authorization_document: str | bytes, *,
        keyring_document: str | bytes, root_public_key: bytes | str,
        journal: RecoveryExecutionJournal, now: datetime | None = None,
    ) -> VerifiedRecoveryAuthorization:
        """Authorize verified restore rollback, checking scope before nonce use."""
        if not isinstance(plan, ARPSCleanupPlan) or not plan.verify_digest() or not plan.items:
            raise RecoveryManagerError("rollback plan is malformed or empty")
        if not isinstance(journal, RecoveryExecutionJournal):
            raise TypeError("journal must be a RecoveryExecutionJournal")
        if any(item.action is not ARPSCleanupAction.RESTORE_MISSING_FILE for item in plan.items):
            raise RecoveryManagerError("rollback currently supports only signed-release restore plans")
        try:
            before = self._state_store.snapshot()
            if before != (ARPSState.RECOVERY_PENDING, plan.state_sequence, plan.state_digest):
                raise RecoveryManagerError("ARPS state is not bound to the exact rollback plan snapshot")
            snapshot = journal.snapshot(plan.plan_id)
            if (
                snapshot.plan_digest != plan.digest
                or snapshot.state_sequence != plan.state_sequence
                or snapshot.state_digest != plan.state_digest
                or len(snapshot.actions) != len(plan.items)
            ):
                raise RecoveryManagerError("journal is not bound to the exact rollback plan")
            for index, action in enumerate(snapshot.actions):
                if (
                    action.index != index or action.relative_path != plan.items[index].relative_path
                    or action.action != ARPSCleanupAction.RESTORE_MISSING_FILE.value
                    or action.status != "verified"
                    or action.expected_sha256 != plan.items[index].expected_sha256
                    or journal.restored_identity(plan.plan_id, index) is None
                ):
                    raise RecoveryManagerError("every rollback target must be verified and inode-journaled")
            preverified = self._challenge_store.verify_pending_with_keyring(
                authorization_document, verifier=self._authorization_verifier,
                keyring_document=keyring_document, root_public_key=root_public_key,
                version_store=self._keyring_version_store, now=now,
            )
            if (
                preverified.recovery_sequence != plan.state_sequence
                or preverified.target_plan_digest != plan.digest
            ):
                raise RecoveryManagerError("signed rollback authority is not bound to this exact plan")
            required = {"rollback_restored_component"}
            allowed = required | {"revalidate_installation"}
            if not required.issubset(set(preverified.actions)) or not set(preverified.actions).issubset(allowed):
                raise RecoveryManagerError("signed authorization does not exclusively cover rollback")
            try:
                recovery_history = journal.authorization_history(plan.plan_id)
                rollback_history = journal.authorization_history(plan.plan_id, rollback=True)
            except Exception:
                raise RecoveryManagerError("rollback authorization history could not be verified") from None
            if not recovery_history:
                raise RecoveryManagerError("rollback requires a journaled original recovery authorization")
            original = recovery_history[0]
            identity_fields = (
                "device_id", "installation_id", "incident_id",
                "recovery_sequence", "target_plan_digest", "target_release_digest",
            )
            candidate = {
                "device_id": preverified.device_id,
                "installation_id": preverified.installation_id,
                "incident_id": preverified.incident_id,
                "recovery_sequence": preverified.recovery_sequence,
                "target_plan_digest": preverified.target_plan_digest,
                "target_release_digest": preverified.target_release_digest,
            }
            if any(candidate[field] != original.get(field) for field in identity_fields):
                raise RecoveryManagerError("rollback authority does not match the original recovery identity and signed release")
            current = now or datetime.now(preverified.expires_at.tzinfo)
            if current.tzinfo is None or current.utcoffset() is None:
                raise RecoveryManagerError("rollback authorization time must be timezone-aware")
            if rollback_history:
                previous_expiry = datetime.fromisoformat(str(rollback_history[-1]["expires_at"]))
                if current.astimezone(previous_expiry.tzinfo) < previous_expiry:
                    raise RecoveryManagerError("previous rollback authority has not expired")
                if preverified.issued_at < previous_expiry:
                    raise RecoveryManagerError("renewed rollback authority was issued before previous authority expired")
                if (
                    preverified.nonce in {record.get("nonce") for record in rollback_history}
                    or preverified.payload_sha256 in {
                        record.get("payload_sha256") for record in rollback_history
                    }
                ):
                    raise RecoveryManagerError("rollback renewal reuses a previous nonce or signed payload")
            authorization = self.authorize(
                authorization_document, keyring_document=keyring_document,
                root_public_key=root_public_key, expected_plan_digest=plan.digest, now=now,
            )
            if self._state_store.snapshot() != before:
                raise RecoveryManagerError("ARPS state changed during rollback authorization")
            if rollback_history:
                journal.record_authorization_renewal(
                    plan.plan_id, authorization, now=now, rollback=True,
                )
            else:
                journal.record_authorization_initial(
                    plan.plan_id, authorization, now=now, rollback=True,
                )
            return authorization
        except RecoveryManagerError:
            raise
        except Exception:
            raise RecoveryManagerError("rollback authorization preflight failed") from None

    def resume_rollback_authorization(
        self,
        plan: ARPSCleanupPlan,
        authorization_document: str | bytes,
        *,
        keyring_document: str | bytes,
        root_public_key: bytes | str,
        journal: RecoveryExecutionJournal,
        now: datetime | None = None,
    ) -> VerifiedRecoveryAuthorization:
        """Re-verify a consumed rollback authority for crash reconciliation."""
        if not isinstance(plan, ARPSCleanupPlan) or not plan.verify_digest() or not plan.items:
            raise RecoveryManagerError("rollback plan is malformed or empty")
        if not isinstance(journal, RecoveryExecutionJournal):
            raise TypeError("journal must be a RecoveryExecutionJournal")
        if any(item.action is not ARPSCleanupAction.RESTORE_MISSING_FILE for item in plan.items):
            raise RecoveryManagerError("rollback currently supports only signed-release restore plans")
        try:
            before = self._state_store.snapshot()
            if before != (ARPSState.RECOVERY_PENDING, plan.state_sequence, plan.state_digest):
                raise RecoveryManagerError("ARPS state no longer matches the rollback plan")
            snapshot = journal.snapshot(plan.plan_id)
            if (
                snapshot.plan_digest != plan.digest
                or snapshot.state_sequence != plan.state_sequence
                or snapshot.state_digest != plan.state_digest
                or len(snapshot.actions) != len(plan.items)
            ):
                raise RecoveryManagerError("rollback journal is not bound to the exact plan")
            for index, action in enumerate(snapshot.actions):
                if (
                    action.index != index
                    or action.relative_path != plan.items[index].relative_path
                    or action.action != ARPSCleanupAction.RESTORE_MISSING_FILE.value
                    or action.status != "verified"
                    or action.expected_sha256 != plan.items[index].expected_sha256
                    or journal.restored_identity(plan.plan_id, index) is None
                ):
                    raise RecoveryManagerError("rollback target is not a verified inode-journaled restore")
            authorization = self._challenge_store.verify_consumed_with_keyring(
                authorization_document,
                verifier=self._authorization_verifier,
                keyring_document=keyring_document,
                root_public_key=root_public_key,
                version_store=self._keyring_version_store,
                now=now,
            )
            if (
                authorization.recovery_sequence != plan.state_sequence
                or authorization.target_plan_digest != plan.digest
            ):
                raise RecoveryManagerError("consumed rollback authority is not bound to this plan")
            required = {"rollback_restored_component"}
            allowed = required | {"revalidate_installation"}
            if not required.issubset(set(authorization.actions)) or not set(authorization.actions).issubset(allowed):
                raise RecoveryManagerError("consumed authority does not exclusively cover rollback")
            history = journal.authorization_history(plan.plan_id, rollback=True)
            if not history or authorization.payload_sha256 != history[-1].get("payload_sha256"):
                raise RecoveryManagerError("consumed rollback authority is not the latest journaled authorization")
            after = self._state_store.snapshot()
            if after != before:
                raise RecoveryManagerError("ARPS state changed during rollback resume authorization")
            return authorization
        except RecoveryManagerError:
            raise
        except Exception:
            raise RecoveryManagerError("previously consumed rollback authority cannot be resumed") from None

    def resume_or_renew_rollback_authorization(
        self,
        plan: ARPSCleanupPlan,
        authorization_document: str | bytes,
        *,
        keyring_document: str | bytes,
        root_public_key: bytes | str,
        journal: RecoveryExecutionJournal,
        now: datetime | None = None,
    ) -> VerifiedRecoveryAuthorization:
        """Resume or renew rollback authority without reusing its original nonce."""
        if not isinstance(journal, RecoveryExecutionJournal):
            raise TypeError("journal must be a RecoveryExecutionJournal")
        try:
            authorization = self.resume_rollback_authorization(
                plan, authorization_document,
                keyring_document=keyring_document,
                root_public_key=root_public_key,
                journal=journal,
                now=now,
            )
            return authorization
        except RecoveryManagerError:
            pass
        try:
            history = journal.authorization_history(plan.plan_id, rollback=True)
            if not history:
                raise RecoveryManagerError("rollback journal has no recorded authorization to renew")
            latest_expiry = datetime.fromisoformat(str(history[-1]["expires_at"]))
        except Exception:
            raise RecoveryManagerError("rollback authorization history cannot be verified") from None
        current = now or datetime.now(latest_expiry.tzinfo)
        if current.tzinfo is None or current.utcoffset() is None:
            raise RecoveryManagerError("rollback renewal time must be timezone-aware")
        if current.astimezone(latest_expiry.tzinfo) < latest_expiry:
            raise RecoveryManagerError("previous rollback authority has not expired")
        return self.authorize_rollback(
            plan, authorization_document,
            keyring_document=keyring_document,
            root_public_key=root_public_key,
            journal=journal,
            now=now,
        )

    def authorize(
        self,
        authorization_document: str | bytes,
        *,
        keyring_document: str | bytes,
        root_public_key: bytes | str,
        expected_plan_digest: str,
        expected_release_digest: str | None = None,
        now: datetime | None = None,
    ) -> VerifiedRecoveryAuthorization:
        """Consume one signed challenge only while the same ARPS state snapshot remains pending.

        The authorization's recovery_sequence and target_plan_digest must
        equal the durable ARPS event sequence and supplied plan digest. A state
        change during verification consumes the nonce
        but fails closed, requiring a fresh challenge after state reconciliation.
        """
        if not isinstance(expected_plan_digest, str) or not _SHA256_RE.fullmatch(expected_plan_digest):
            raise RecoveryManagerError("expected_plan_digest must be a lowercase SHA-256 digest")
        try:
            before = self._state_store.snapshot()
        except Exception:
            raise RecoveryManagerError("persisted ARPS state could not be verified") from None
        state, sequence, digest = before
        if state is not ARPSState.RECOVERY_PENDING:
            raise RecoveryManagerError("ARPS is not in RECOVERY_PENDING")
        try:
            authorization = self._challenge_store.consume_with_keyring(
                authorization_document,
                verifier=self._authorization_verifier,
                keyring_document=keyring_document,
                root_public_key=root_public_key,
                version_store=self._keyring_version_store,
                now=now,
            )
        except Exception:
            raise RecoveryManagerError("signed recovery authorization was rejected") from None
        if authorization.recovery_sequence != sequence:
            raise RecoveryManagerError("authorization is not bound to the current ARPS sequence")
        if authorization.target_plan_digest != expected_plan_digest:
            raise RecoveryManagerError("authorization is not bound to the exact recovery plan")
        if expected_release_digest is not None and authorization.target_release_digest != expected_release_digest:
            raise RecoveryManagerError("authorization is not bound to the exact signed release")
        try:
            after = self._state_store.snapshot()
        except Exception:
            raise RecoveryManagerError("ARPS state became unverifiable during authorization") from None
        if after != before:
            raise RecoveryManagerError("ARPS state changed during recovery authorization")
        return authorization
