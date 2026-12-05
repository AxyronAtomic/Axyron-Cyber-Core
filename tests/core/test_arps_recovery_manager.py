from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.protection.cleanup_plan import ARPSCleanupAction, ARPSCleanupItem, ARPSCleanupPlan
from core.protection.recovery_manager import RecoveryManager, RecoveryManagerError
from core.protection.recovery_journal import RecoveryExecutionJournal
from core.protection.recovery_store import RecoveryChallengeStore
from core.protection.recovery_keyring import RecoveryKeyringVersionStore
from core.protection.sqlite_store import ARPSStateStore
from core.protection.state_machine import ARPSEvent, ARPSState


class RecoveryManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.now = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
        self.admin = Ed25519PrivateKey.generate()
        self.admin_public = self.admin.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.root_signer = Ed25519PrivateKey.generate()
        self.root_public = self.root_signer.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.state = ARPSStateStore(self.root / "arps.sqlite3")
        self.challenges = RecoveryChallengeStore(self.root / "challenges.sqlite3")
        self.versions = RecoveryKeyringVersionStore(self.root / "keyring.sqlite3")
        self.addCleanup(self.state.close)
        self.addCleanup(self.challenges.close)
        self.addCleanup(self.versions.close)

    def _enter_recovery_pending(self):
        self.state.transition(ARPSEvent.INITIAL_TAMPER_CONFIRMED)
        self.state.transition(ARPSEvent.LOCKDOWN_APPLIED)
        self.state.transition(ARPSEvent.RECOVERY_CHALLENGE_ISSUED)
        state, sequence, _ = self.state.snapshot()
        self.assertIs(state, ARPSState.RECOVERY_PENDING)
        return sequence

    def _challenge_and_documents(self, sequence, *, plan_digest="a" * 64, release_digest=None, actions=("revalidate_installation",)):
        challenge = self.challenges.issue(
            device_id="device-1",
            installation_id="install-1",
            incident_id="incident-1",
            recovery_sequence=sequence,
            now=self.now,
        )
        authorization_payload = {
            "schema_version": 1,
            "key_id": "admin-key",
            "device_id": challenge.device_id,
            "installation_id": challenge.installation_id,
            "incident_id": challenge.incident_id,
            "nonce": challenge.nonce,
            "issued_at": (self.now + timedelta(seconds=1)).isoformat(),
            "expires_at": (challenge.expires_at - timedelta(seconds=1)).isoformat(),
            "actions": list(actions),
            "recovery_sequence": sequence,
            "target_plan_digest": plan_digest,
        }
        if release_digest is not None:
            authorization_payload["target_release_digest"] = release_digest
        canonical_auth = json.dumps(
            authorization_payload, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("utf-8")
        authorization = json.dumps({
            **authorization_payload,
            "signature": base64.b64encode(self.admin.sign(canonical_auth)).decode("ascii"),
        })

        keyring_payload = {
            "schema_version": 1,
            "keyring_version": 1,
            "issued_at": (self.now - timedelta(minutes=1)).isoformat(),
            "expires_at": (self.now + timedelta(days=10)).isoformat(),
            "keys": [{
                "key_id": "admin-key",
                "public_key": base64.b64encode(self.admin_public).decode("ascii"),
                "not_before": (self.now - timedelta(days=1)).isoformat(),
                "expires_at": (self.now + timedelta(days=9)).isoformat(),
                "revoked_at": None,
            }],
        }
        canonical_keyring = json.dumps(
            keyring_payload, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("utf-8")
        keyring = json.dumps({
            **keyring_payload,
            "signature": base64.b64encode(self.root_signer.sign(canonical_keyring)).decode("ascii"),
        })
        return authorization, keyring

    def test_authorize_requires_pending_state_and_returns_signed_authority(self):
        sequence = self._enter_recovery_pending()
        authorization, keyring = self._challenge_and_documents(sequence)
        manager = RecoveryManager(
            state_store=self.state,
            challenge_store=self.challenges,
            keyring_version_store=self.versions,
        )
        verified = manager.authorize(
            authorization,
            keyring_document=keyring,
            root_public_key=self.root_public,
            expected_plan_digest="a" * 64,
            now=self.now + timedelta(seconds=2),
        )
        self.assertEqual(verified.key_id, "admin-key")
        self.assertEqual(verified.recovery_sequence, sequence)
        self.assertIs(self.state.state, ARPSState.RECOVERY_PENDING)

    def _cleanup_plan_bound_to_current_snapshot(self, sequence):
        state, current_sequence, state_digest = self.state.snapshot()
        self.assertIs(state, ARPSState.RECOVERY_PENDING)
        self.assertEqual(sequence, current_sequence)
        unsigned = ARPSCleanupPlan(
            plan_id="plan-1",
            manifest_version="1.0.0",
            manifest_payload_sha256="c" * 64,
            state_sequence=current_sequence,
            state_digest=state_digest,
            installation_root=str(self.root / "install"),
            created_at=self.now,
            items=(ARPSCleanupItem(
                relative_path="core.bin",
                action=ARPSCleanupAction.QUARANTINE_MISMATCHED_FILE,
                expected_sha256="d" * 64,
                actual_sha256="e" * 64,
            ),),
            digest="",
        )
        return ARPSCleanupPlan(
            plan_id=unsigned.plan_id,
            manifest_version=unsigned.manifest_version,
            manifest_payload_sha256=unsigned.manifest_payload_sha256,
            state_sequence=unsigned.state_sequence,
            state_digest=unsigned.state_digest,
            installation_root=unsigned.installation_root,
            created_at=unsigned.created_at,
            items=unsigned.items,
            digest=hashlib.sha256(unsigned._canonical_payload()).hexdigest(),
        )

    def test_authorize_plan_binds_exact_snapshot_digest_and_action_scope(self):
        sequence = self._enter_recovery_pending()
        plan = self._cleanup_plan_bound_to_current_snapshot(sequence)
        authorization, keyring = self._challenge_and_documents(
            sequence,
            plan_digest=plan.digest,
            actions=("quarantine_manifest_owned_component", "revalidate_installation"),
        )
        manager = RecoveryManager(
            state_store=self.state,
            challenge_store=self.challenges,
            keyring_version_store=self.versions,
        )
        verified = manager.authorize_plan(
            plan,
            authorization,
            keyring_document=keyring,
            root_public_key=self.root_public,
            now=self.now + timedelta(seconds=2),
        )
        self.assertIn("quarantine_manifest_owned_component", verified.actions)
        self.assertIs(self.state.state, ARPSState.RECOVERY_PENDING)

    def test_authorize_plan_rejects_wrong_scope_without_consuming_challenge(self):
        sequence = self._enter_recovery_pending()
        plan = self._cleanup_plan_bound_to_current_snapshot(sequence)
        wrong_scope, keyring = self._challenge_and_documents(
            sequence,
            plan_digest=plan.digest,
            actions=("revalidate_installation",),
        )
        manager = RecoveryManager(
            state_store=self.state,
            challenge_store=self.challenges,
            keyring_version_store=self.versions,
        )

        with self.assertRaises(RecoveryManagerError):
            manager.authorize_plan(
                plan,
                wrong_scope,
                keyring_document=keyring,
                root_public_key=self.root_public,
                now=self.now + timedelta(seconds=2),
            )

        accepted = self.versions._db.execute(
            "SELECT version,digest FROM accepted_keyring WHERE singleton=1"
        ).fetchone()
        self.assertIsNone(accepted, "failed scope preflight must not advance keyring anti-rollback state")
        with self.assertRaises(Exception) as caught:
            self.challenges.verify_consumed_with_keyring(
                wrong_scope,
                verifier=manager._authorization_verifier,
                keyring_document=keyring,
                root_public_key=self.root_public,
                version_store=self.versions,
                now=self.now + timedelta(seconds=2),
            )
        self.assertIn("not been consumed", str(caught.exception))
        self.assertIs(self.state.state, ARPSState.RECOVERY_PENDING)

    def test_authorize_and_journal_plan_persists_before_any_execution(self):
        sequence = self._enter_recovery_pending()
        plan = self._cleanup_plan_bound_to_current_snapshot(sequence)
        authorization, keyring = self._challenge_and_documents(
            sequence,
            plan_digest=plan.digest,
            actions=("quarantine_manifest_owned_component", "revalidate_installation"),
        )
        manager = RecoveryManager(
            state_store=self.state,
            challenge_store=self.challenges,
            keyring_version_store=self.versions,
        )
        with RecoveryExecutionJournal(self.root / "execution.sqlite3") as journal:
            verified, snapshot = manager.authorize_and_journal_plan(
                plan,
                authorization,
                keyring_document=keyring,
                root_public_key=self.root_public,
                journal=journal,
                now=self.now + timedelta(seconds=2),
            )
            self.assertEqual(verified.target_plan_digest, plan.digest)
            self.assertEqual(snapshot.status, "prepared")
            self.assertEqual(snapshot.actions[0].status, "planned")
            self.assertTrue(journal.verify())

    def test_complete_recovery_actions_rejects_incomplete_journal(self):
        sequence = self._enter_recovery_pending()
        plan = self._cleanup_plan_bound_to_current_snapshot(sequence)
        authorization, keyring = self._challenge_and_documents(
            sequence,
            plan_digest=plan.digest,
            actions=("quarantine_manifest_owned_component", "revalidate_installation"),
        )
        manager = RecoveryManager(
            state_store=self.state,
            challenge_store=self.challenges,
            keyring_version_store=self.versions,
        )
        with RecoveryExecutionJournal(self.root / "incomplete-completion.sqlite3") as journal:
            manager.authorize_and_journal_plan(
                plan, authorization, keyring_document=keyring,
                root_public_key=self.root_public, journal=journal,
                now=self.now + timedelta(seconds=2),
            )
            with self.assertRaises(RecoveryManagerError):
                manager.complete_recovery_actions(plan, journal=journal)
            self.assertIs(self.state.state, ARPSState.RECOVERY_PENDING)

    def test_complete_recovery_actions_requires_all_verified_and_enters_license_gate(self):
        sequence = self._enter_recovery_pending()
        plan = self._cleanup_plan_bound_to_current_snapshot(sequence)
        authorization, keyring = self._challenge_and_documents(
            sequence,
            plan_digest=plan.digest,
            actions=("quarantine_manifest_owned_component", "revalidate_installation"),
        )
        manager = RecoveryManager(
            state_store=self.state,
            challenge_store=self.challenges,
            keyring_version_store=self.versions,
        )
        with RecoveryExecutionJournal(self.root / "complete-recovery.sqlite3") as journal:
            manager.authorize_and_journal_plan(
                plan, authorization, keyring_document=keyring,
                root_public_key=self.root_public, journal=journal,
                now=self.now + timedelta(seconds=2),
            )
            journal.transition_action(plan.plan_id, 0, "started", now=self.now + timedelta(seconds=3))
            journal.transition_action(plan.plan_id, 0, "completed", now=self.now + timedelta(seconds=4))
            journal.transition_action(plan.plan_id, 0, "verified", now=self.now + timedelta(seconds=5))
            self.assertIs(
                manager.complete_recovery_actions(plan, journal=journal),
                ARPSState.RECOVERED_LICENSE_REQUIRED,
            )
            self.assertIs(self.state.state, ARPSState.RECOVERED_LICENSE_REQUIRED)

    def test_authorize_plan_rejects_plan_from_previous_state_snapshot(self):
        sequence = self._enter_recovery_pending()
        plan = self._cleanup_plan_bound_to_current_snapshot(sequence)
        # A later persisted event changes the sequence and digest.
        self.state.transition(ARPSEvent.RECOVERY_AUTHORIZATION_REJECTED)
        manager = RecoveryManager(
            state_store=self.state,
            challenge_store=self.challenges,
            keyring_version_store=self.versions,
        )
        with self.assertRaises(RecoveryManagerError):
            manager.authorize_plan(
                plan,
                "{}",
                keyring_document="{}",
                root_public_key=self.root_public,
                now=self.now,
            )

    def test_rejects_authorization_when_state_is_not_recovery_pending(self):
        self.state.transition(ARPSEvent.INITIAL_VERIFICATION_PASSED)
        manager = RecoveryManager(
            state_store=self.state,
            challenge_store=self.challenges,
            keyring_version_store=self.versions,
        )
        with self.assertRaises(RecoveryManagerError):
            manager.authorize(
                "{}",
                keyring_document="{}",
                root_public_key=self.root_public,
                expected_plan_digest="a" * 64,
                now=self.now,
            )

    def test_rejects_authorization_bound_to_different_plan_digest(self):
        sequence = self._enter_recovery_pending()
        authorization, keyring = self._challenge_and_documents(sequence)
        manager = RecoveryManager(
            state_store=self.state,
            challenge_store=self.challenges,
            keyring_version_store=self.versions,
        )
        with self.assertRaises(RecoveryManagerError):
            manager.authorize(
                authorization,
                keyring_document=keyring,
                root_public_key=self.root_public,
                expected_plan_digest="b" * 64,
                now=self.now + timedelta(seconds=2),
            )
        self.assertIs(self.state.state, ARPSState.RECOVERY_PENDING)

    def test_rejects_authorization_bound_to_different_arps_sequence(self):
        sequence = self._enter_recovery_pending()
        authorization, keyring = self._challenge_and_documents(sequence + 1)
        manager = RecoveryManager(
            state_store=self.state,
            challenge_store=self.challenges,
            keyring_version_store=self.versions,
        )
        with self.assertRaises(RecoveryManagerError):
            manager.authorize(
                authorization,
                keyring_document=keyring,
                root_public_key=self.root_public,
                expected_plan_digest="a" * 64,
                now=self.now + timedelta(seconds=2),
            )
        self.assertIs(self.state.state, ARPSState.RECOVERY_PENDING)


    def _restore_plan_bound_to_current_snapshot(self, sequence):
        state, current_sequence, state_digest = self.state.snapshot()
        self.assertIs(state, ARPSState.RECOVERY_PENDING)
        self.assertEqual(sequence, current_sequence)
        unsigned = ARPSCleanupPlan(
            plan_id="rollback-plan-1",
            manifest_version="1.0.0",
            manifest_payload_sha256="c" * 64,
            state_sequence=current_sequence,
            state_digest=state_digest,
            installation_root=str(self.root / "install"),
            created_at=self.now,
            items=(ARPSCleanupItem(
                relative_path="core.bin",
                action=ARPSCleanupAction.RESTORE_MISSING_FILE,
                expected_sha256="d" * 64,
                actual_sha256=None,
            ),),
            digest="",
        )
        return ARPSCleanupPlan(
            plan_id=unsigned.plan_id,
            manifest_version=unsigned.manifest_version,
            manifest_payload_sha256=unsigned.manifest_payload_sha256,
            state_sequence=unsigned.state_sequence,
            state_digest=unsigned.state_digest,
            installation_root=unsigned.installation_root,
            created_at=unsigned.created_at,
            items=unsigned.items,
            digest=hashlib.sha256(unsigned._canonical_payload()).hexdigest(),
        )

    def _prepare_verified_restore_journal(self, manager, plan):
        initial_doc, keyring = self._challenge_and_documents(
            plan.state_sequence,
            plan_digest=plan.digest,
            release_digest="f" * 64,
            actions=("restore_manifest_owned_component", "restore_signed_release"),
        )
        initial_authority = manager.authorize(
            initial_doc,
            keyring_document=keyring,
            root_public_key=self.root_public,
            expected_plan_digest=plan.digest,
            now=self.now + timedelta(seconds=2),
        )
        journal = RecoveryExecutionJournal(self.root / "rollback-journal.sqlite3")
        self.addCleanup(journal.close)
        journal.prepare(plan, initial_authority, now=self.now + timedelta(seconds=2))
        journal.transition_action(plan.plan_id, 0, "started", now=self.now + timedelta(seconds=3))
        journal.record_restored_identity(
            plan.plan_id, 0, device=1, inode=42, size=12, mode=0o644,
            sha256="d" * 64, now=self.now + timedelta(seconds=3),
        )
        journal.transition_action(plan.plan_id, 0, "completed", now=self.now + timedelta(seconds=4))
        journal.transition_action(plan.plan_id, 0, "verified", now=self.now + timedelta(seconds=5))
        return journal

    def test_authorize_rollback_requires_verified_inode_journal_and_distinct_scope(self):
        sequence = self._enter_recovery_pending()
        plan = self._restore_plan_bound_to_current_snapshot(sequence)
        manager = RecoveryManager(
            state_store=self.state,
            challenge_store=self.challenges,
            keyring_version_store=self.versions,
        )
        journal = self._prepare_verified_restore_journal(manager, plan)
        rollback_doc, keyring = self._challenge_and_documents(
            sequence,
            plan_digest=plan.digest,
            release_digest="f" * 64,
            actions=("rollback_restored_component", "revalidate_installation"),
        )
        verified = manager.authorize_rollback(
            plan,
            rollback_doc,
            keyring_document=keyring,
            root_public_key=self.root_public,
            journal=journal,
            now=self.now + timedelta(seconds=6),
        )
        self.assertIn("rollback_restored_component", verified.actions)
        self.assertEqual(verified.target_plan_digest, plan.digest)


    def test_authorize_rollback_rejects_wrong_scope_without_consuming_challenge(self):
        sequence = self._enter_recovery_pending()
        plan = self._restore_plan_bound_to_current_snapshot(sequence)
        manager = RecoveryManager(
            state_store=self.state, challenge_store=self.challenges,
            keyring_version_store=self.versions,
        )
        journal = self._prepare_verified_restore_journal(manager, plan)
        wrong_scope, keyring = self._challenge_and_documents(
            sequence, plan_digest=plan.digest,
            actions=("restore_manifest_owned_component",),
        )
        with self.assertRaises(RecoveryManagerError):
            manager.authorize_rollback(
                plan, wrong_scope, keyring_document=keyring,
                root_public_key=self.root_public, journal=journal,
                now=self.now + timedelta(seconds=6),
            )
        with self.assertRaises(Exception) as caught:
            self.challenges.verify_consumed_with_keyring(
                wrong_scope, verifier=manager._authorization_verifier,
                keyring_document=keyring, root_public_key=self.root_public,
                version_store=self.versions, now=self.now + timedelta(seconds=6),
            )
        self.assertIn("not been consumed", str(caught.exception))

    def test_authorize_rollback_rejects_restore_not_yet_verified(self):
        sequence = self._enter_recovery_pending()
        plan = self._restore_plan_bound_to_current_snapshot(sequence)
        manager = RecoveryManager(
            state_store=self.state,
            challenge_store=self.challenges,
            keyring_version_store=self.versions,
        )
        initial_doc, keyring = self._challenge_and_documents(
            sequence,
            plan_digest=plan.digest,
            release_digest="f" * 64,
            actions=("restore_manifest_owned_component", "restore_signed_release"),
        )
        initial_authority = manager.authorize(
            initial_doc,
            keyring_document=keyring,
            root_public_key=self.root_public,
            expected_plan_digest=plan.digest,
            now=self.now + timedelta(seconds=2),
        )
        journal = RecoveryExecutionJournal(self.root / "unverified-rollback.sqlite3")
        self.addCleanup(journal.close)
        journal.prepare(plan, initial_authority, now=self.now + timedelta(seconds=2))
        journal.transition_action(plan.plan_id, 0, "started", now=self.now + timedelta(seconds=3))
        journal.record_restored_identity(
            plan.plan_id, 0, device=1, inode=42, size=12, mode=0o644,
            sha256="d" * 64, now=self.now + timedelta(seconds=3),
        )
        rollback_doc, keyring = self._challenge_and_documents(
            sequence,
            plan_digest=plan.digest,
            actions=("rollback_restored_component",),
        )
        with self.assertRaises(RecoveryManagerError):
            manager.authorize_rollback(
                plan,
                rollback_doc,
                keyring_document=keyring,
                root_public_key=self.root_public,
                journal=journal,
                now=self.now + timedelta(seconds=4),
            )


if __name__ == "__main__":
    unittest.main()
