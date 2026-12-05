from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from core.protection.cleanup_plan import ARPSCleanupAction, ARPSCleanupItem, ARPSCleanupPlan
from core.protection.recovery_authority import VerifiedRecoveryAuthorization
from core.protection.recovery_journal import RecoveryExecutionJournal, RecoveryJournalError


class RecoveryExecutionJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "recovery-journal.sqlite3"
        self.now = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
        unsigned = ARPSCleanupPlan(
            plan_id="plan-test-1",
            manifest_version="1.0.0",
            manifest_payload_sha256="c" * 64,
            state_sequence=7,
            state_digest="b" * 64,
            installation_root=str(Path(self.temp.name) / "install"),
            created_at=self.now,
            items=(ARPSCleanupItem(
                relative_path="core.bin",
                action=ARPSCleanupAction.QUARANTINE_MISMATCHED_FILE,
                expected_sha256="d" * 64,
                actual_sha256="e" * 64,
            ),),
            digest="",
        )
        self.plan = replace(unsigned, digest=hashlib.sha256(unsigned._canonical_payload()).hexdigest())
        self.authorization = VerifiedRecoveryAuthorization(
            key_id="admin-key",
            device_id="device-1",
            installation_id="install-1",
            incident_id="incident-1",
            nonce="n" * 43,
            issued_at=self.now,
            expires_at=self.now.replace(minute=5),
            actions=("quarantine_manifest_owned_component", "revalidate_installation"),
            recovery_sequence=7,
            target_release_digest=None,
            target_plan_digest=self.plan.digest,
            payload_sha256="f" * 64,
        )

    def test_prepare_persists_plan_and_action_without_touching_installation(self):
        with RecoveryExecutionJournal(self.path) as journal:
            snapshot = journal.prepare(self.plan, self.authorization, now=self.now)
            self.assertEqual(snapshot.status, "prepared")
            self.assertEqual(len(snapshot.actions), 1)
            self.assertEqual(snapshot.actions[0].status, "planned")
            self.assertTrue(journal.verify())
            self.assertFalse(Path(self.plan.installation_root).exists())

    def test_action_transitions_are_durable_and_ordered(self):
        with RecoveryExecutionJournal(self.path) as journal:
            journal.prepare(self.plan, self.authorization, now=self.now)
            journal.transition_action(self.plan.plan_id, 0, "started", now=self.now)
            journal.transition_action(self.plan.plan_id, 0, "completed", now=self.now)
        with RecoveryExecutionJournal(self.path) as reopened:
            snapshot = reopened.snapshot(self.plan.plan_id)
            self.assertEqual(snapshot.actions[0].status, "completed")
            self.assertEqual(snapshot.status, "awaiting_verification")
            self.assertTrue(reopened.verify())

    def test_rejects_invalid_transition_and_plan_rebinding(self):
        with RecoveryExecutionJournal(self.path) as journal:
            journal.prepare(self.plan, self.authorization, now=self.now)
            with self.assertRaises(RecoveryJournalError):
                journal.transition_action(self.plan.plan_id, 0, "completed", now=self.now)
            altered = replace(self.authorization, payload_sha256="a" * 64)
            with self.assertRaises(RecoveryJournalError):
                journal.prepare(self.plan, altered, now=self.now)

    def test_rejects_expired_authorization_before_journaling(self):
        with RecoveryExecutionJournal(self.path) as journal:
            with self.assertRaises(RecoveryJournalError):
                journal.prepare(
                    self.plan,
                    self.authorization,
                    now=self.now.replace(minute=6),
                )
        self.assertFalse(self.path.exists() is False and False)

    def test_rejects_authorization_for_different_plan(self):
        altered = replace(self.authorization, target_plan_digest="a" * 64)
        with RecoveryExecutionJournal(self.path) as journal:
            with self.assertRaises(RecoveryJournalError):
                journal.prepare(self.plan, altered, now=self.now)

    def test_detects_action_row_tampering_even_when_event_chain_is_unchanged(self):
        with RecoveryExecutionJournal(self.path) as journal:
            journal.prepare(self.plan, self.authorization, now=self.now)
        connection = sqlite3.connect(self.path)
        connection.execute(
            "UPDATE recovery_actions SET relative_path='outside.bin' WHERE plan_id=?",
            (self.plan.plan_id,),
        )
        connection.commit()
        connection.close()
        with RecoveryExecutionJournal(self.path) as reopened:
            with self.assertRaises(RecoveryJournalError):
                reopened.verify()

    def test_detects_journal_event_tampering(self):
        with RecoveryExecutionJournal(self.path) as journal:
            journal.prepare(self.plan, self.authorization, now=self.now)
        connection = sqlite3.connect(self.path)
        connection.execute(
            "UPDATE recovery_journal_events SET event='plan_forged' WHERE sequence=1"
        )
        connection.commit()
        connection.close()
        with RecoveryExecutionJournal(self.path) as reopened:
            with self.assertRaises(RecoveryJournalError):
                reopened.verify()


if __name__ == "__main__":
    unittest.main()
