from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import multiprocessing
import os
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.integrity.guardian import IntegrityEntry, IntegrityManifest
from core.protection.cleanup_plan import ARPSCleanupAction, ARPSCleanupItem, ARPSCleanupPlan
from core.protection.recovery_executor import (
    ARPSRecoveryExecutor,
    RecoveryExecutorError,
    _lock_installation,
    _unlock_installation,
)
from core.protection.recovery_journal import RecoveryExecutionJournal
from core.protection.recovery_manager import RecoveryManager, RecoveryManagerError
from core.protection.recovery_store import RecoveryChallengeStore
from core.protection.recovery_keyring import RecoveryKeyringVersionStore
from core.protection.sqlite_store import ARPSStateStore
from core.protection.state_machine import ARPSEvent, ARPSState


class ARPSRecoveryExecutorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.install = self.base / "install"
        self.install.mkdir()
        self.now = datetime.now(timezone.utc)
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
        self.state = ARPSStateStore(self.base / "arps.sqlite3")
        self.challenges = RecoveryChallengeStore(self.base / "challenges.sqlite3")
        self.versions = RecoveryKeyringVersionStore(self.base / "keyring.sqlite3")
        self.journal = RecoveryExecutionJournal(self.base / "journal.sqlite3")
        for resource in (self.state, self.challenges, self.versions, self.journal):
            self.addCleanup(resource.close)
        self.state.transition(ARPSEvent.INITIAL_TAMPER_CONFIRMED)
        self.state.transition(ARPSEvent.LOCKDOWN_APPLIED)
        self.state.transition(ARPSEvent.RECOVERY_CHALLENGE_ISSUED)
        self.sequence = self.state.snapshot()[1]
        self.manager = RecoveryManager(
            state_store=self.state,
            challenge_store=self.challenges,
            keyring_version_store=self.versions,
        )

    def _signed_manifest(self, expected_bytes: bytes, relative_path: str = "core.bin"):
        entry = IntegrityEntry(relative_path, hashlib.sha256(expected_bytes).hexdigest())
        unsigned = IntegrityManifest("1.0.0", (entry,), "placeholder")
        signature = base64.b64encode(self.root_signer.sign(unsigned.signing_payload())).decode("ascii")
        return IntegrityManifest("1.0.0", (entry,), signature)

    def _plan(self, manifest: IntegrityManifest, actual_bytes: bytes, relative_path: str = "core.bin"):
        state, sequence, state_digest = self.state.snapshot()
        self.assertIs(state, ARPSState.RECOVERY_PENDING)
        unsigned = ARPSCleanupPlan(
            plan_id=str(uuid.uuid4()),
            manifest_version=manifest.version,
            manifest_payload_sha256=hashlib.sha256(manifest.signing_payload()).hexdigest(),
            state_sequence=sequence,
            state_digest=state_digest,
            installation_root=str(self.install.resolve()),
            created_at=self.now,
            items=(ARPSCleanupItem(
                relative_path=relative_path,
                action=ARPSCleanupAction.QUARANTINE_MISMATCHED_FILE,
                expected_sha256=manifest.entries[0].sha256,
                actual_sha256=hashlib.sha256(actual_bytes).hexdigest(),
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

    def _authorization(self, plan: ARPSCleanupPlan, *, now=None, device_id="device-1", installation_id="install-1", incident_id="incident-1"):
        current = now or self.now
        challenge = self.challenges.issue(
            device_id=device_id,
            installation_id=installation_id,
            incident_id=incident_id,
            recovery_sequence=self.sequence,
            now=current - timedelta(seconds=2),
        )
        payload = {
            "schema_version": 1,
            "key_id": "admin-key",
            "device_id": challenge.device_id,
            "installation_id": challenge.installation_id,
            "incident_id": challenge.incident_id,
            "nonce": challenge.nonce,
            "issued_at": (current - timedelta(seconds=1)).isoformat(),
            "expires_at": (challenge.expires_at - timedelta(seconds=1)).isoformat(),
            "actions": ["quarantine_manifest_owned_component", "revalidate_installation"],
            "recovery_sequence": self.sequence,
            "target_plan_digest": plan.digest,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
        authorization = json.dumps({
            **payload,
            "signature": base64.b64encode(self.admin.sign(canonical)).decode("ascii"),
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
        keyring_canonical = json.dumps(
            keyring_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        ).encode()
        keyring = json.dumps({
            **keyring_payload,
            "signature": base64.b64encode(self.root_signer.sign(keyring_canonical)).decode("ascii"),
        })
        return authorization, keyring

    def test_renews_expired_authority_with_new_challenge_and_append_only_history(self):
        expected_bytes = b"known-good release bytes"
        actual_bytes = b"tampered bytes"
        manifest = self._signed_manifest(expected_bytes)
        plan = self._plan(manifest, actual_bytes)
        first_document, keyring = self._authorization(plan)
        self.manager.authorize_and_journal_plan(
            plan, first_document, keyring_document=keyring,
            root_public_key=self.root_public, journal=self.journal, now=self.now,
        )
        renewed_at = self.now + timedelta(minutes=6)
        renewed_document, _ = self._authorization(plan, now=renewed_at)
        renewed, snapshot = self.manager.resume_or_renew_authorization(
            plan, renewed_document, keyring_document=keyring,
            root_public_key=self.root_public, journal=self.journal, now=renewed_at,
        )
        history = self.journal.authorization_history(plan.plan_id)
        self.assertEqual(len(history), 2)
        self.assertEqual(history[-1]["payload_sha256"], renewed.payload_sha256)
        self.assertNotEqual(history[0]["nonce"], history[-1]["nonce"])
        self.assertEqual(snapshot.authorization_digest, history[0]["payload_sha256"])
        self.assertTrue(self.journal.verify())

    def test_recovery_renewal_identity_mismatch_does_not_consume_fresh_challenge(self):
        expected_bytes = b"known-good release bytes"
        actual_bytes = b"tampered bytes"
        manifest = self._signed_manifest(expected_bytes)
        plan = self._plan(manifest, actual_bytes)
        first_document, keyring = self._authorization(plan)
        self.manager.authorize_and_journal_plan(
            plan, first_document, keyring_document=keyring,
            root_public_key=self.root_public, journal=self.journal, now=self.now,
        )
        renewed_at = self.now + timedelta(minutes=6)
        mismatched, _ = self._authorization(
            plan, now=renewed_at, device_id="different-device",
        )
        with self.assertRaises(RecoveryManagerError):
            self.manager.resume_or_renew_authorization(
                plan, mismatched, keyring_document=keyring,
                root_public_key=self.root_public, journal=self.journal, now=renewed_at,
            )
        history = self.journal.authorization_history(plan.plan_id)
        self.assertEqual(len(history), 1)
        pending = self.challenges.verify_pending_with_keyring(
            mismatched, verifier=self.manager._authorization_verifier,
            keyring_document=keyring, root_public_key=self.root_public,
            version_store=self.versions, now=renewed_at,
        )
        self.assertEqual(pending.device_id, "different-device")
    @unittest.skipUnless(sys.platform.startswith("linux"), "quarantine execution is Linux-only in this phase")
    def test_quarantines_only_the_manifest_owned_mismatched_file(self):
        expected_bytes = b"known-good release bytes"
        actual_bytes = b"tampered bytes"
        (self.install / "core.bin").write_bytes(actual_bytes)
        manifest = self._signed_manifest(expected_bytes)
        plan = self._plan(manifest, actual_bytes)
        authorization, keyring = self._authorization(plan)
        executor = ARPSRecoveryExecutor(
            state_store=self.state,
            recovery_manager=self.manager,
            journal=self.journal,
        )

        results = executor.execute_quarantine_plan(
            plan,
            authorization,
            keyring_document=keyring,
            root_public_key=self.root_public,
            manifest=manifest,
            manifest_public_key=self.root_public,
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].status, "verified")
        self.assertFalse((self.install / "core.bin").exists())
        quarantined = self.install / results[0].quarantine_relative_path
        self.assertEqual(quarantined.read_bytes(), actual_bytes)
        self.assertEqual(self.journal.snapshot(plan.plan_id).actions[0].status, "verified")
        self.assertTrue(self.journal.verify())
        self.assertIs(self.state.state, ARPSState.RECOVERY_PENDING)

    @unittest.skipUnless(sys.platform.startswith("linux"), "quarantine execution is Linux-only in this phase")
    def test_resumes_after_atomic_move_before_journal_completion(self):
        expected_bytes = b"known-good release bytes"
        actual_bytes = b"tampered bytes"
        source = self.install / "core.bin"
        source.write_bytes(actual_bytes)
        manifest = self._signed_manifest(expected_bytes)
        plan = self._plan(manifest, actual_bytes)
        authorization, keyring = self._authorization(plan)
        verified, prepared = self.manager.authorize_and_journal_plan(
            plan,
            authorization,
            keyring_document=keyring,
            root_public_key=self.root_public,
            journal=self.journal,
        )
        self.assertEqual(prepared.actions[0].status, "planned")
        self.journal.transition_action(plan.plan_id, 0, "started")

        quarantine_root = self.install / ".axyron-quarantine"
        quarantine_root.mkdir(mode=0o700)
        quarantine_plan = quarantine_root / plan.plan_id
        quarantine_plan.mkdir(mode=0o700)
        target = quarantine_plan / "000000-core.bin"
        os.rename(source, target)  # Simulate a crash after the atomic move.

        executor = ARPSRecoveryExecutor(
            state_store=self.state, recovery_manager=self.manager, journal=self.journal,
        )
        results = executor.execute_quarantine_plan(
            plan,
            authorization,
            keyring_document=keyring,
            root_public_key=self.root_public,
            manifest=manifest,
            manifest_public_key=self.root_public,
            resume=True,
        )
        self.assertEqual(results[0].status, "verified")
        self.assertFalse(source.exists())
        self.assertEqual(target.read_bytes(), actual_bytes)
        self.assertEqual(self.journal.snapshot(plan.plan_id).actions[0].status, "verified")
        self.assertTrue(self.journal.verify())

    @unittest.skipUnless(sys.platform.startswith("linux"), "quarantine execution is Linux-only in this phase")
    def test_refuses_symlink_without_following_or_moving_its_target(self):
        expected_bytes = b"known-good"
        actual_bytes = b"tampered"
        outside = self.base / "outside.bin"
        outside.write_bytes(actual_bytes)
        nested = self.install / "evil"
        nested.mkdir()
        link = nested / "link.bin"
        link.symlink_to(outside)
        manifest = self._signed_manifest(expected_bytes, "evil/link.bin")
        plan = self._plan(manifest, actual_bytes, "evil/link.bin")
        authorization, keyring = self._authorization(plan)
        executor = ARPSRecoveryExecutor(
            state_store=self.state, recovery_manager=self.manager, journal=self.journal,
        )
        with self.assertRaises(RecoveryExecutorError):
            executor.execute_quarantine_plan(
                plan, authorization, keyring_document=keyring,
                root_public_key=self.root_public, manifest=manifest,
                manifest_public_key=self.root_public,
            )
        self.assertTrue(link.is_symlink())
        self.assertEqual(outside.read_bytes(), actual_bytes)

    @unittest.skipUnless(sys.platform.startswith("linux"), "quarantine execution is Linux-only in this phase")
    def test_refuses_hard_linked_component(self):
        expected_bytes = b"known-good"
        actual_bytes = b"tampered"
        source = self.install / "core.bin"
        source.write_bytes(actual_bytes)
        second_link = self.base / "second-link.bin"
        os.link(source, second_link)
        manifest = self._signed_manifest(expected_bytes)
        plan = self._plan(manifest, actual_bytes)
        authorization, keyring = self._authorization(plan)
        executor = ARPSRecoveryExecutor(
            state_store=self.state, recovery_manager=self.manager, journal=self.journal,
        )
        with self.assertRaises(RecoveryExecutorError):
            executor.execute_quarantine_plan(
                plan, authorization, keyring_document=keyring,
                root_public_key=self.root_public, manifest=manifest,
                manifest_public_key=self.root_public,
            )
        self.assertTrue(source.exists())
        self.assertTrue(second_link.exists())
        self.assertEqual(source.stat().st_ino, second_link.stat().st_ino)

    def test_rejects_invalid_manifest_before_consuming_authorization(self):
        actual_bytes = b"tampered"
        expected_bytes = b"known-good"
        (self.install / "core.bin").write_bytes(actual_bytes)
        manifest = self._signed_manifest(expected_bytes)
        plan = self._plan(manifest, actual_bytes)
        authorization, keyring = self._authorization(plan)
        invalid = IntegrityManifest(manifest.version, manifest.entries, base64.b64encode(b"x" * 64).decode())
        executor = ARPSRecoveryExecutor(
            state_store=self.state,
            recovery_manager=self.manager,
            journal=self.journal,
        )
        with self.assertRaises(RecoveryExecutorError):
            executor.execute_quarantine_plan(
                plan,
                authorization,
                keyring_document=keyring,
                root_public_key=self.root_public,
                manifest=invalid,
                manifest_public_key=self.root_public,
            )
        self.assertTrue((self.install / "core.bin").exists())
        self.assertFalse((self.install / ".axyron-quarantine").exists())

    def test_rejects_missing_file_restoration_without_consuming_authority(self):
        expected_bytes = b"known-good"
        manifest = self._signed_manifest(expected_bytes)
        plan = self._plan(manifest, b"placeholder")
        from dataclasses import replace
        from core.protection.cleanup_plan import ARPSCleanupAction
        unsigned = replace(
            plan,
            items=(replace(plan.items[0], action=ARPSCleanupAction.RESTORE_MISSING_FILE),),
            digest="",
        )
        plan = replace(unsigned, digest=hashlib.sha256(unsigned._canonical_payload()).hexdigest())
        authorization, keyring = self._authorization(plan)
        executor = ARPSRecoveryExecutor(
            state_store=self.state,
            recovery_manager=self.manager,
            journal=self.journal,
        )
        with self.assertRaises(RecoveryExecutorError):
            executor.execute_quarantine_plan(
                plan,
                authorization,
                keyring_document=keyring,
                root_public_key=self.root_public,
                manifest=manifest,
                manifest_public_key=self.root_public,
            )
        self.assertFalse((self.install / ".axyron-quarantine").exists())


def _competing_installation_lock_worker(path, attempting, acquired, release):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    locked = False
    try:
        attempting.set()
        _lock_installation(descriptor)
        locked = True
        acquired.set()
        release.wait(5)
    finally:
        if locked:
            _unlock_installation(descriptor)
        os.close(descriptor)


@unittest.skipUnless(sys.platform.startswith("linux"), "installation flock coordination is Linux-only")
class InstallationRecoveryLockProcessTests(unittest.TestCase):
    def test_independent_process_waits_for_exclusive_installation_lock(self):
        context = multiprocessing.get_context("spawn")
        attempting = context.Event()
        acquired = context.Event()
        release = context.Event()
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        descriptor = os.open(self.installation_path(), flags)
        process = context.Process(
            target=_competing_installation_lock_worker,
            args=(self.installation_path(), attempting, acquired, release),
        )
        try:
            _lock_installation(descriptor)
            process.start()
            self.assertTrue(attempting.wait(3), "worker did not reach the lock acquisition")
            self.assertFalse(
                acquired.wait(0.25),
                "a second process acquired the installation lock while it was held",
            )
            _unlock_installation(descriptor)
            self.assertTrue(acquired.wait(3), "worker did not acquire the lock after release")
        finally:
            release.set()
            if process.pid is not None:
                process.join(5)
                if process.is_alive():
                    process.terminate()
                    process.join(2)
            os.close(descriptor)
        self.assertEqual(process.exitcode, 0)

    @staticmethod
    def installation_path():
        return str(Path(tempfile.gettempdir()) / f"axyron-lock-test-{os.getpid()}")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "installation"
        self.path.mkdir(mode=0o700)

    def installation_path(self):
        return str(self.path)


if __name__ == "__main__":
    unittest.main()
