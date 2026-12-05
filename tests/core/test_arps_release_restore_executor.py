from __future__ import annotations

import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.integrity.guardian import IntegrityEntry, IntegrityManifest
from core.protection.cleanup_plan import ARPSCleanupAction, ARPSCleanupItem, ARPSCleanupPlan
from core.protection.recovery_journal import RecoveryExecutionJournal
from core.protection.recovery_manager import RecoveryManager
from core.protection.recovery_release import RecoveryReleaseFile, RecoveryReleaseManifest
from core.protection.recovery_restore_executor import ARPSReleaseRestoreExecutor, RecoveryRestoreError
from core.protection.recovery_rollback_executor import ARPSReleaseRollbackExecutor, RecoveryRollbackError
from core.protection.recovery_keyring import RecoveryKeyringVersionStore
from core.protection.recovery_store import RecoveryChallengeStore, RecoveryChallengeError
from core.protection.sqlite_store import ARPSStateStore
from core.protection.state_machine import ARPSEvent, ARPSState


@unittest.skipUnless(os.name == "posix" and __import__("sys").platform.startswith("linux"), "Linux executor only")
class ARPSReleaseRestoreExecutorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.install = self.base / "install"
        self.install.mkdir(mode=0o700)
        (self.install / "bin").mkdir(mode=0o700)
        self.assertTrue((self.install / "bin").is_dir())
        self.stage = self.base / "staged-release"
        self.stage.mkdir(mode=0o700)
        (self.stage / "bin").mkdir(mode=0o700)
        self.payload = b"verified release component bytes\x00\x01"
        self.path = "bin/core.bin"
        self.artifact_path = self.stage / self.path
        self.artifact_path.write_bytes(self.payload)
        self.artifact_path.chmod(0o600)

        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.root_signer = Ed25519PrivateKey.generate()
        self.root_public = self.root_signer.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw,
        )
        self.admin_signer = Ed25519PrivateKey.generate()
        self.admin_public = self.admin_signer.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw,
        )
        self.release_signer = Ed25519PrivateKey.generate()
        self.release_public = self.release_signer.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw,
        )

        self.state = ARPSStateStore(self.base / "arps.sqlite3")
        self.challenges = RecoveryChallengeStore(self.base / "challenges.sqlite3")
        self.versions = RecoveryKeyringVersionStore(self.base / "keyring.sqlite3")
        self.journal = RecoveryExecutionJournal(self.base / "journal.sqlite3")
        for resource in (self.state, self.challenges, self.versions, self.journal):
            self.addCleanup(resource.close)
        self.state.transition(ARPSEvent.INITIAL_TAMPER_CONFIRMED)
        self.state.transition(ARPSEvent.LOCKDOWN_APPLIED)
        self.state.transition(ARPSEvent.RECOVERY_CHALLENGE_ISSUED)
        self.state_snapshot = self.state.snapshot()
        self.manager = RecoveryManager(
            state_store=self.state,
            challenge_store=self.challenges,
            keyring_version_store=self.versions,
        )
        self.integrity = self._signed_integrity_manifest()
        self.release = self._signed_release_manifest()
        self.plan = self._plan()
        self.authorization, self.keyring = self._authorization_and_keyring()
        self.executor = ARPSReleaseRestoreExecutor(
            state_store=self.state,
            recovery_manager=self.manager,
            journal=self.journal,
        )

    def _signed_integrity_manifest(self):
        entry = IntegrityEntry(self.path, hashlib.sha256(self.payload).hexdigest())
        unsigned = IntegrityManifest("2.0.0", (entry,), "placeholder")
        signature = base64.b64encode(self.root_signer.sign(unsigned.signing_payload())).decode("ascii")
        return IntegrityManifest("2.0.0", (entry,), signature)

    def _signed_release_manifest(self):
        file_entry = RecoveryReleaseFile(
            path=self.path,
            sha256=hashlib.sha256(self.payload).hexdigest(),
            size=len(self.payload),
            mode=0o755,
        )
        unsigned = RecoveryReleaseManifest(
            schema="axyron-recovery-release-v1",
            key_id="release-key",
            release_id="release-2.0.0",
            version="2.0.0",
            integrity_manifest_sha256=hashlib.sha256(self.integrity.signing_payload()).hexdigest(),
            issued_at=self.now - timedelta(minutes=1),
            expires_at=self.now + timedelta(days=7),
            files=(file_entry,),
            signature="placeholder",
        )
        signature = base64.b64encode(self.release_signer.sign(unsigned.signing_payload())).decode("ascii")
        return replace(unsigned, signature=signature)

    def _plan(self):
        state, sequence, digest = self.state_snapshot
        unsigned = ARPSCleanupPlan(
            plan_id=str(uuid.uuid4()),
            manifest_version=self.integrity.version,
            manifest_payload_sha256=hashlib.sha256(self.integrity.signing_payload()).hexdigest(),
            state_sequence=sequence,
            state_digest=digest,
            installation_root=str(self.install.resolve()),
            created_at=self.now,
            items=(ARPSCleanupItem(
                relative_path=self.path,
                action=ARPSCleanupAction.RESTORE_MISSING_FILE,
                expected_sha256=self.integrity.entries[0].sha256,
                actual_sha256=None,
            ),),
            digest="",
        )
        return replace(unsigned, digest=hashlib.sha256(unsigned._canonical_payload()).hexdigest())

    def _authorization_and_keyring(self):
        challenge = self.challenges.issue(
            device_id="device-restore",
            installation_id="install-restore",
            incident_id="incident-restore",
            recovery_sequence=self.state_snapshot[1],
            now=self.now - timedelta(seconds=2),
        )
        payload = {
            "schema_version": 1,
            "key_id": "admin-key",
            "device_id": challenge.device_id,
            "installation_id": challenge.installation_id,
            "incident_id": challenge.incident_id,
            "nonce": challenge.nonce,
            "issued_at": (self.now - timedelta(seconds=1)).isoformat(),
            "expires_at": (challenge.expires_at - timedelta(seconds=1)).isoformat(),
            "actions": [
                "restore_manifest_owned_component",
                "restore_signed_release",
                "revalidate_installation",
            ],
            "recovery_sequence": self.state_snapshot[1],
            "target_plan_digest": self.plan.digest,
            "target_release_digest": self.release.release_digest,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
        authorization = json.dumps({
            **payload,
            "signature": base64.b64encode(self.admin_signer.sign(canonical)).decode("ascii"),
        })
        keyring_payload = {
            "schema_version": 1,
            "keyring_version": 1,
            "issued_at": (self.now - timedelta(minutes=2)).isoformat(),
            "expires_at": (self.now + timedelta(days=10)).isoformat(),
            "keys": [
                {
                    "key_id": "admin-key",
                    "public_key": base64.b64encode(self.admin_public).decode("ascii"),
                    "not_before": (self.now - timedelta(days=1)).isoformat(),
                    "expires_at": (self.now + timedelta(days=9)).isoformat(),
                    "revoked_at": None,
                },
                {
                    "key_id": "release-key",
                    "public_key": base64.b64encode(self.release_public).decode("ascii"),
                    "not_before": (self.now - timedelta(days=1)).isoformat(),
                    "expires_at": (self.now + timedelta(days=9)).isoformat(),
                    "revoked_at": None,
                    "purpose": "release_signing",
                },
            ],
        }
        keyring_canonical = json.dumps(
            keyring_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        ).encode()
        keyring = json.dumps({
            **keyring_payload,
            "signature": base64.b64encode(self.root_signer.sign(keyring_canonical)).decode("ascii"),
        })
        return authorization, keyring

    def _restore(self, *, resume=False):
        return self.executor.restore_missing_files(
            self.plan,
            self.authorization,
            keyring_document=self.keyring,
            root_public_key=self.root_public,
            integrity_manifest=self.integrity,
            integrity_manifest_public_key=self.root_public,
            release_manifest=self.release,
            release_key_id="release-key",
            staging_root=self.stage,
            resume=resume,
        )

    def test_restores_missing_file_atomically_with_signed_mode(self):
        results = self._restore()
        restored = self.install / self.path
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].status, "verified")
        self.assertEqual(restored.read_bytes(), self.payload)
        self.assertEqual(restored.stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.journal.snapshot(self.plan.plan_id).actions[0].status, "verified")
        identity = self.journal.restored_identity(self.plan.plan_id, 0)
        self.assertEqual(identity["device"], restored.stat().st_dev)
        self.assertEqual(identity["inode"], restored.stat().st_ino)
        self.assertEqual(identity["sha256"], hashlib.sha256(self.payload).hexdigest())
        self.assertTrue(self.journal.verify())
        self.assertIs(self.state.state, ARPSState.RECOVERY_PENDING)

    def test_refuses_tampered_staged_artifact_before_consuming_authorization(self):
        self.artifact_path.write_bytes(b"attacker-controlled")
        with self.assertRaises(Exception):
            self._restore()
        self.assertFalse((self.install / self.path).exists())
        self.assertTrue(self.journal.verify())
        trusted = self.manager._keyring_verifier.verify(
            self.keyring, root_public_key=self.root_public,
        )[2]
        with self.assertRaises(RecoveryChallengeError):
            self.challenges.verify_consumed(
                self.authorization,
                verifier=self.manager._authorization_verifier,
                trusted_keyring=trusted,
            )

    def test_refuses_existing_destination_without_overwriting(self):
        target = self.install / self.path
        target.write_bytes(b"preserve existing")
        with self.assertRaises(RecoveryRestoreError):
            self._restore()
        self.assertEqual(target.read_bytes(), b"preserve existing")
        trusted = self.manager._keyring_verifier.verify(
            self.keyring, root_public_key=self.root_public,
        )[2]
        with self.assertRaises(RecoveryChallengeError):
            self.challenges.verify_consumed(
                self.authorization,
                verifier=self.manager._authorization_verifier,
                trusted_keyring=trusted,
            )

    def test_rejects_symlink_destination_parent_before_consuming_authorization(self):
        real_parent = self.install / "bin-real"
        (self.install / "bin").rename(real_parent)
        (self.install / "bin").symlink_to(real_parent, target_is_directory=True)
        with self.assertRaises(RecoveryRestoreError):
            self._restore()
        self.assertFalse((real_parent / "core.bin").exists())
        trusted = self.manager._keyring_verifier.verify(
            self.keyring, root_public_key=self.root_public,
        )[2]
        with self.assertRaises(RecoveryChallengeError):
            self.challenges.verify_consumed(
                self.authorization,
                verifier=self.manager._authorization_verifier,
                trusted_keyring=trusted,
            )

    def test_resume_rejects_same_content_replacement_with_different_inode(self):
        original = self.journal.transition_action
        def fail_on_completed(plan_id, index, target_status, **kwargs):
            if target_status == "completed":
                raise RuntimeError("simulated interruption after rename")
            return original(plan_id, index, target_status, **kwargs)
        self.journal.transition_action = fail_on_completed
        with self.assertRaises(RuntimeError):
            self._restore()
        self.journal.transition_action = original
        target = self.install / self.path
        replacement = target.with_name("replacement.bin")
        replacement.write_bytes(self.payload)
        replacement.chmod(0o755)
        target.unlink()
        replacement.rename(target)
        with self.assertRaisesRegex(RecoveryRestoreError, "inode identity"):
            self._restore(resume=True)
        self.assertEqual(target.read_bytes(), self.payload)
        self.assertEqual(self.journal.snapshot(self.plan.plan_id).actions[0].status, "started")

    def test_resumes_after_atomic_rename_before_journal_completion(self):
        original = self.journal.transition_action
        def fail_on_completed(plan_id, index, target_status, **kwargs):
            if target_status == "completed":
                raise RuntimeError("simulated interruption after rename")
            return original(plan_id, index, target_status, **kwargs)
        self.journal.transition_action = fail_on_completed
        with self.assertRaises(RuntimeError):
            self._restore()
        self.journal.transition_action = original
        target = self.install / self.path
        self.assertEqual(target.read_bytes(), self.payload)
        self.assertEqual(self.journal.snapshot(self.plan.plan_id).actions[0].status, "started")
        results = self._restore(resume=True)
        self.assertEqual(results[0].status, "verified")
        self.assertEqual(self.journal.snapshot(self.plan.plan_id).actions[0].status, "verified")


    def _rollback_authorization(self, *, now=None, device_id="device-restore", installation_id="install-restore", incident_id="incident-restore", release_digest=None):
        current = now or self.now
        challenge = self.challenges.issue(
            device_id=device_id,
            installation_id=installation_id,
            incident_id=incident_id,
            recovery_sequence=self.state_snapshot[1],
            now=current,
        )
        payload = {
            "schema_version": 1,
            "key_id": "admin-key",
            "device_id": challenge.device_id,
            "installation_id": challenge.installation_id,
            "incident_id": challenge.incident_id,
            "nonce": challenge.nonce,
            "issued_at": (current + timedelta(seconds=1)).isoformat(),
            "expires_at": (challenge.expires_at - timedelta(seconds=1)).isoformat(),
            "actions": ["rollback_restored_component"],
            "recovery_sequence": self.state_snapshot[1],
            "target_release_digest": release_digest or self.release.release_digest,
            "target_plan_digest": self.plan.digest,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
        document = json.dumps({
            **payload,
            "signature": base64.b64encode(self.admin_signer.sign(canonical)).decode("ascii"),
        })
        return document

    def _rollback(self, authorization, *, resume=False, now=None):
        executor = ARPSReleaseRollbackExecutor(
            state_store=self.state,
            recovery_manager=self.manager,
            journal=self.journal,
        )
        return executor.rollback_verified_files(
            self.plan,
            authorization,
            keyring_document=self.keyring,
            root_public_key=self.root_public,
            resume=resume,
            now=now or self.now + timedelta(seconds=2),
        )

    def test_rolls_back_verified_restore_by_atomic_move_without_deleting(self):
        self._restore()
        authorization = self._rollback_authorization()
        results = self._rollback(authorization)
        target = self.install / self.path
        saved = self.install / ".axyron-rollback" / self.plan.plan_id / "action-000000.rollback"
        self.assertFalse(target.exists())
        self.assertEqual(saved.read_bytes(), self.payload)
        self.assertEqual(results[0].status, "completed")
        self.assertEqual(self.journal.rollback_state(self.plan.plan_id, 0), "completed")
        self.assertEqual(self.journal.snapshot(self.plan.plan_id).actions[0].status, "verified")
        self.assertIs(self.state.state, ARPSState.RECOVERY_PENDING)

    def test_resumes_after_atomic_move_before_rollback_journal_update(self):
        self._restore()
        authorization = self._rollback_authorization()
        original = self.journal.record_rollback_moved
        def interrupt(*args, **kwargs):
            raise RuntimeError("simulated crash after atomic move")
        self.journal.record_rollback_moved = interrupt
        with self.assertRaises(RecoveryRollbackError):
            self._rollback(authorization)
        self.journal.record_rollback_moved = original
        target = self.install / self.path
        saved = self.install / ".axyron-rollback" / self.plan.plan_id / "action-000000.rollback"
        self.assertFalse(target.exists())
        self.assertEqual(saved.read_bytes(), self.payload)
        results = self._rollback(authorization, resume=True, now=self.now + timedelta(seconds=3))
        self.assertEqual(results[0].status, "completed")
        self.assertEqual(self.journal.rollback_state(self.plan.plan_id, 0), "completed")

    def test_renews_expired_rollback_authority_after_interrupted_move(self):
        self._restore()
        original = self.journal.record_rollback_moved

        def interrupt(*args, **kwargs):
            raise RuntimeError("simulated crash after rollback rename")

        self.journal.record_rollback_moved = interrupt
        first_authorization = self._rollback_authorization()
        with self.assertRaises(RecoveryRollbackError):
            self._rollback(first_authorization)
        self.journal.record_rollback_moved = original

        premature_at = self.now + timedelta(seconds=10)
        premature_authorization = self._rollback_authorization(now=premature_at)
        with self.assertRaises(RecoveryRollbackError):
            self._rollback(
                premature_authorization, resume=True,
                now=premature_at + timedelta(seconds=2),
            )
        self.assertEqual(
            len(self.journal.authorization_history(self.plan.plan_id, rollback=True)),
            1,
        )
        trusted = self.manager._keyring_verifier.verify(
            self.keyring, root_public_key=self.root_public,
        )[2]
        with self.assertRaises(RecoveryChallengeError):
            self.challenges.verify_consumed(
                premature_authorization,
                verifier=self.manager._authorization_verifier,
                trusted_keyring=trusted,
            )

        issued_too_early_at = self.now + timedelta(seconds=10)
        issued_too_early = self._rollback_authorization(now=issued_too_early_at)
        after_previous_expiry = self.now + timedelta(minutes=5, seconds=1)
        with self.assertRaises(RecoveryRollbackError):
            self._rollback(
                issued_too_early, resume=True, now=after_previous_expiry,
            )
        with self.assertRaises(RecoveryChallengeError):
            self.challenges.verify_consumed(
                issued_too_early,
                verifier=self.manager._authorization_verifier,
                trusted_keyring=trusted,
            )

        renewed_at = self.now + timedelta(minutes=6)
        renewed_authorization = self._rollback_authorization(now=renewed_at)
        results = self._rollback(
            renewed_authorization, resume=True, now=renewed_at + timedelta(seconds=2),
        )
        self.assertEqual(results[0].status, "completed")
        history = self.journal.authorization_history(self.plan.plan_id, rollback=True)
        self.assertEqual(len(history), 2)
        self.assertNotEqual(history[0]["nonce"], history[1]["nonce"])
        self.assertEqual(
            self.journal.rollback_state(self.plan.plan_id, 0),
            "completed",
        )
        self.assertTrue(self.journal.verify())

    def test_refuses_same_content_replacement_with_different_inode(self):
        self._restore()
        target = self.install / self.path
        replacement = target.with_name("replacement.bin")
        replacement.write_bytes(self.payload)
        replacement.chmod(0o755)
        target.unlink()
        replacement.rename(target)
        authorization = self._rollback_authorization()
        with self.assertRaises(RecoveryRollbackError):
            self._rollback(authorization)
        self.assertEqual(target.read_bytes(), self.payload)
        self.assertFalse((self.install / ".axyron-rollback").exists())

    def test_rollback_authority_must_match_original_recovery_identity_before_consumption(self):
        self._restore()
        mismatches = (
            {"device_id": "different-device"},
            {"installation_id": "different-installation"},
            {"incident_id": "different-incident"},
            {"release_digest": "e" * 64},
        )
        trusted = self.manager._keyring_verifier.verify(
            self.keyring, root_public_key=self.root_public,
        )[2]
        for mismatch in mismatches:
            with self.subTest(mismatch=mismatch):
                authorization = self._rollback_authorization(**mismatch)
                with self.assertRaises(RecoveryRollbackError):
                    self._rollback(authorization)
                self.assertEqual(
                    self.journal.authorization_history(self.plan.plan_id, rollback=True),
                    (),
                )
                with self.assertRaises(RecoveryChallengeError):
                    self.challenges.verify_consumed(
                        authorization,
                        verifier=self.manager._authorization_verifier,
                        trusted_keyring=trusted,
                    )
                self.assertFalse((self.install / ".axyron-rollback" / self.plan.plan_id).exists())
    def test_invalid_authorization_does_not_create_rollback_plan_directory(self):
        self._restore()
        namespace = self.install / ".axyron-rollback"
        namespace.mkdir(mode=0o700)
        plan_dir = namespace / self.plan.plan_id
        self.assertFalse(plan_dir.exists())

        with self.assertRaises(RecoveryRollbackError):
            self._rollback("not-a-valid-signed-authorization")

        self.assertTrue(namespace.is_dir())
        self.assertFalse(plan_dir.exists())

    def test_refuses_occupied_rollback_destination_without_overwriting(self):
        self._restore()
        namespace = self.install / ".axyron-rollback"
        namespace.mkdir(mode=0o700)
        plan_dir = namespace / self.plan.plan_id
        plan_dir.mkdir(mode=0o700)
        destination = plan_dir / "action-000000.rollback"
        destination.write_bytes(b"pre-existing data")
        destination.chmod(0o600)
        authorization = self._rollback_authorization()
        with self.assertRaises(RecoveryRollbackError):
            self._rollback(authorization)
        self.assertEqual(destination.read_bytes(), b"pre-existing data")
        self.assertEqual((self.install / self.path).read_bytes(), self.payload)

    def test_resumes_after_moved_event_before_completed_event(self):
        self._restore()
        authorization = self._rollback_authorization()
        original = self.journal.record_rollback_completed

        def interrupt(*args, **kwargs):
            raise RuntimeError("simulated crash after durable moved event")

        self.journal.record_rollback_completed = interrupt
        with self.assertRaises(RecoveryRollbackError):
            self._rollback(authorization)
        self.journal.record_rollback_completed = original

        saved = self.install / ".axyron-rollback" / self.plan.plan_id / "action-000000.rollback"
        self.assertEqual(saved.read_bytes(), self.payload)
        self.assertEqual(self.journal.rollback_state(self.plan.plan_id, 0), "moved")
        results = self._rollback(
            authorization, resume=True, now=self.now + timedelta(seconds=3),
        )
        self.assertEqual(results[0].status, "completed")
        self.assertEqual(self.journal.rollback_state(self.plan.plan_id, 0), "completed")
        self.assertTrue(self.journal.verify())

    def test_refuses_symlink_substituted_for_verified_restore(self):
        self._restore()
        target = self.install / self.path
        target.unlink()
        outside = self.base / "outside.bin"
        outside.write_bytes(self.payload)
        target.symlink_to(outside)
        authorization = self._rollback_authorization()

        with self.assertRaises(RecoveryRollbackError):
            self._rollback(authorization)

        self.assertTrue(target.is_symlink())
        self.assertEqual(outside.read_bytes(), self.payload)
        self.assertFalse((self.install / ".axyron-rollback").exists())

    def test_refuses_hardlinked_verified_restore(self):
        self._restore()
        target = self.install / self.path
        second_link = self.base / "external-hardlink.bin"
        os.link(target, second_link)
        authorization = self._rollback_authorization()

        with self.assertRaises(RecoveryRollbackError):
            self._rollback(authorization)

        self.assertEqual(target.read_bytes(), self.payload)
        self.assertEqual(second_link.read_bytes(), self.payload)
        self.assertEqual(target.stat().st_ino, second_link.stat().st_ino)
        self.assertFalse((self.install / ".axyron-rollback").exists())

    def test_journal_rejects_rollback_completion_without_intent(self):
        self._restore()
        with self.assertRaises(Exception):
            self.journal.record_rollback_moved(self.plan.plan_id, 0)
        with self.assertRaises(Exception):
            self.journal.record_rollback_completed(self.plan.plan_id, 0)
        self.assertEqual(self.journal.rollback_state(self.plan.plan_id, 0), "none")
        self.assertTrue(self.journal.verify())


if __name__ == "__main__":
    unittest.main()
