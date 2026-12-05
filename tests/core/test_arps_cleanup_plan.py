from __future__ import annotations

import base64
from dataclasses import replace
import hashlib
import sqlite3
import tempfile
import unittest
from uuid import uuid4
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.integrity.guardian import (
    IntegrityEntry,
    IntegrityFinding,
    IntegrityManifest,
    IntegrityReport,
)
from core.protection.cleanup_plan import (
    ARPSCleanupAction,
    ARPSCleanupPlanError,
    ARPSCleanupPlanner,
)
from core.protection.sqlite_store import ARPSStateStore
from core.protection.state_machine import ARPSEvent, ARPSState


class ARPSCleanupPlannerTests(unittest.TestCase):
    def _fixture(self, directory: Path, *, actual: bytes | None = b"modified"):
        root = directory / "install"
        root.mkdir()
        component = root / "core.bin"
        if actual is not None:
            component.write_bytes(actual)
        expected = b"trusted"
        entry = IntegrityEntry("core.bin", hashlib.sha256(expected).hexdigest())
        private = Ed25519PrivateKey.generate()
        unsigned = IntegrityManifest("1.0.0", (entry,), "pending")
        signature = base64.b64encode(private.sign(unsigned.signing_payload())).decode("ascii")
        manifest = IntegrityManifest("1.0.0", (entry,), signature)
        public = private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return root, component, manifest, public, entry

    def _build(self, root, report, manifest, public, *, state=ARPSState.CLEANUP_PENDING):
        with ARPSStateStore(root.parent / f"arps-{uuid4().hex}.sqlite3") as store:
            store.transition(ARPSEvent.INITIAL_TAMPER_CONFIRMED)
            store.transition(ARPSEvent.LOCKDOWN_APPLIED)
            if state in {ARPSState.CLEANUP_PENDING, ARPSState.RECOVERY_PENDING}:
                store.transition(ARPSEvent.CLEANUP_PLAN_VERIFIED)
            if state is ARPSState.RECOVERY_PENDING:
                store.transition(ARPSEvent.RECOVERY_CHALLENGE_ISSUED)
            return ARPSCleanupPlanner().build(
                report=report,
                manifest=manifest,
                trusted_public_key=public,
                installation_root=root,
                state_store=store,
            )

    def test_mismatched_owned_file_gets_quarantine_plan_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root, component, manifest, public, entry = self._fixture(Path(directory))
            actual = hashlib.sha256(component.read_bytes()).hexdigest()
            report = IntegrityReport(
                "1.0.0", True,
                (IntegrityFinding("core.bin", "HASH_MISMATCH", entry.sha256, actual),),
            )
            plan = self._build(root, report, manifest, public)
            self.assertEqual(len(plan.items), 1)
            self.assertEqual(plan.items[0].action, ARPSCleanupAction.QUARANTINE_MISMATCHED_FILE)
            self.assertEqual(component.read_bytes(), b"modified")
            self.assertEqual(len(plan.digest), 64)
            self.assertEqual(plan.state_sequence, 3)
            self.assertEqual(len(plan.state_digest), 64)
            self.assertTrue(plan.verify_digest())
            self.assertFalse(replace(plan, installation_root=str(root / "different")).verify_digest())

    def test_cleanup_plan_can_bind_to_recovery_pending_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root, component, manifest, public, entry = self._fixture(Path(directory))
            actual = hashlib.sha256(component.read_bytes()).hexdigest()
            report = IntegrityReport("1.0.0", True, (
                IntegrityFinding("core.bin", "HASH_MISMATCH", entry.sha256, actual),
            ))
            plan = self._build(root, report, manifest, public, state=ARPSState.RECOVERY_PENDING)
            self.assertEqual(plan.state_sequence, 4)
            self.assertTrue(plan.verify_digest())

    def test_missing_owned_file_gets_restore_plan(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, manifest, public, entry = self._fixture(Path(directory), actual=None)
            report = IntegrityReport(
                "1.0.0", True,
                (IntegrityFinding("core.bin", "CRITICAL_FILE_MISSING", entry.sha256),),
            )
            plan = self._build(root, report, manifest, public)
            self.assertEqual(plan.items[0].action, ARPSCleanupAction.RESTORE_MISSING_FILE)

    def test_report_hash_is_rechecked_against_disk_before_planning(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, manifest, public, entry = self._fixture(Path(directory))
            forged_actual = hashlib.sha256(b"forged report value").hexdigest()
            report = IntegrityReport("1.0.0", True, (
                IntegrityFinding("core.bin", "HASH_MISMATCH", entry.sha256, forged_actual),
            ))
            with self.assertRaises(ARPSCleanupPlanError):
                self._build(root, report, manifest, public)

    def test_cleanup_plan_requires_persisted_cleanup_pending_state(self):
        with tempfile.TemporaryDirectory() as directory:
            root, component, manifest, public, entry = self._fixture(Path(directory))
            actual = hashlib.sha256(component.read_bytes()).hexdigest()
            report = IntegrityReport("1.0.0", True, (
                IntegrityFinding("core.bin", "HASH_MISMATCH", entry.sha256, actual),
            ))
            with self.assertRaises(ARPSCleanupPlanError):
                self._build(root, report, manifest, public, state=ARPSState.LOCKDOWN)

    def test_corrupt_persistent_state_blocks_cleanup_planning(self):
        with tempfile.TemporaryDirectory() as directory:
            root, component, manifest, public, entry = self._fixture(Path(directory))
            db_path = root.parent / "arps.sqlite3"
            with ARPSStateStore(db_path) as store:
                store.transition(ARPSEvent.INITIAL_TAMPER_CONFIRMED)
                store.transition(ARPSEvent.LOCKDOWN_APPLIED)
                store.transition(ARPSEvent.CLEANUP_PLAN_VERIFIED)
            connection = sqlite3.connect(db_path)
            connection.execute("UPDATE arps_snapshot SET state='normal' WHERE singleton=1")
            connection.commit()
            connection.close()
            actual = hashlib.sha256(component.read_bytes()).hexdigest()
            report = IntegrityReport("1.0.0", True, (
                IntegrityFinding("core.bin", "HASH_MISMATCH", entry.sha256, actual),
            ))
            with ARPSStateStore(db_path) as store:
                with self.assertRaises(ARPSCleanupPlanError):
                    ARPSCleanupPlanner().build(
                        report=report, manifest=manifest, trusted_public_key=public,
                        installation_root=root, state_store=store,
                    )

    def test_invalid_signature_or_unverified_report_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root, component, manifest, public, entry = self._fixture(Path(directory))
            actual = hashlib.sha256(component.read_bytes()).hexdigest()
            report = IntegrityReport("1.0.0", True, (
                IntegrityFinding("core.bin", "HASH_MISMATCH", entry.sha256, actual),
            ))
            wrong_key = Ed25519PrivateKey.generate().public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            with ARPSStateStore(root.parent / "arps.sqlite3") as store:
                store.transition(ARPSEvent.INITIAL_TAMPER_CONFIRMED)
                store.transition(ARPSEvent.LOCKDOWN_APPLIED)
                store.transition(ARPSEvent.CLEANUP_PLAN_VERIFIED)
                with self.assertRaises(ARPSCleanupPlanError):
                    ARPSCleanupPlanner().build(
                        report=report, manifest=manifest, trusted_public_key=wrong_key,
                        installation_root=root, state_store=store,
                    )
            with self.assertRaises(ARPSCleanupPlanError):
                self._build(
                    root, IntegrityReport("1.0.0", False, report.findings), manifest, public,
                )

    def test_report_version_must_match_signed_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root, component, manifest, public, entry = self._fixture(Path(directory))
            actual = hashlib.sha256(component.read_bytes()).hexdigest()
            report = IntegrityReport("0.9.0", True, (
                IntegrityFinding("core.bin", "HASH_MISMATCH", entry.sha256, actual),
            ))
            with self.assertRaises(ARPSCleanupPlanError):
                self._build(root, report, manifest, public)

    def test_empty_report_cannot_create_cleanup_plan(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, manifest, public, _ = self._fixture(Path(directory))
            with self.assertRaises(ARPSCleanupPlanError):
                self._build(root, IntegrityReport("1.0.0", True, ()), manifest, public)

    def test_unrecognized_finding_is_never_planned(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, manifest, public, entry = self._fixture(Path(directory))
            report = IntegrityReport(
                "1.0.0", True,
                (IntegrityFinding("core.bin", "SYMLINK_OR_REPARSE_IN_CRITICAL_PATH", entry.sha256),),
            )
            with self.assertRaises(ARPSCleanupPlanError):
                self._build(root, report, manifest, public)

    def test_symlink_target_is_never_planned(self):
        with tempfile.TemporaryDirectory() as directory:
            root, component, manifest, public, entry = self._fixture(Path(directory))
            target = root / "external.bin"
            target.write_bytes(b"external")
            component.unlink()
            component.symlink_to(target)
            report = IntegrityReport(
                "1.0.0", True,
                (IntegrityFinding("core.bin", "HASH_MISMATCH", entry.sha256, hashlib.sha256(b"external").hexdigest()),),
            )
            with self.assertRaises(ARPSCleanupPlanError):
                self._build(root, report, manifest, public)


if __name__ == "__main__":
    unittest.main()
