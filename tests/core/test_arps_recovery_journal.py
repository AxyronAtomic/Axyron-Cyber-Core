from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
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

    def test_authorization_renewal_requires_same_scope_fresh_nonce_and_expiry(self):
        with RecoveryExecutionJournal(self.path) as journal:
            journal.prepare(self.plan, self.authorization, now=self.now)
            renewed_at = self.now + timedelta(minutes=5)
            renewed = replace(
                self.authorization,
                nonce="r" * 43,
                issued_at=renewed_at,
                expires_at=renewed_at + timedelta(minutes=5),
                payload_sha256="a" * 64,
            )
            journal.record_authorization_renewal(
                self.plan.plan_id, renewed, now=renewed_at,
            )
            history = journal.authorization_history(self.plan.plan_id)
            self.assertEqual(len(history), 2)
            self.assertEqual(history[-1]["nonce"], renewed.nonce)

            early = replace(
                renewed, nonce="e" * 43,
                issued_at=self.now + timedelta(minutes=4),
                expires_at=self.now + timedelta(minutes=9),
                payload_sha256="b" * 64,
            )
            with self.assertRaises(RecoveryJournalError):
                journal.record_authorization_renewal(
                    self.plan.plan_id, early, now=self.now + timedelta(minutes=4),
                )

            replay = replace(
                renewed, issued_at=renewed_at + timedelta(minutes=6),
                expires_at=renewed_at + timedelta(minutes=11),
                payload_sha256="c" * 64,
            )
            with self.assertRaises(RecoveryJournalError):
                journal.record_authorization_renewal(
                    self.plan.plan_id, replay, now=replay.issued_at,
                )

            changed_scope = replace(
                renewed, nonce="s" * 43,
                actions=("revalidate_installation",),
                issued_at=renewed_at + timedelta(minutes=6),
                expires_at=renewed_at + timedelta(minutes=11),
                payload_sha256="d" * 64,
            )
            with self.assertRaises(RecoveryJournalError):
                journal.record_authorization_renewal(
                    self.plan.plan_id, changed_scope, now=changed_scope.issued_at,
                )
            self.assertTrue(journal.verify())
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


    def _restore_plan_and_authorization(self):
        item = replace(
            self.plan.items[0],
            action=ARPSCleanupAction.RESTORE_MISSING_FILE,
            actual_sha256=None,
        )
        unsigned = replace(self.plan, items=(item,), digest="")
        plan = replace(unsigned, digest=hashlib.sha256(unsigned._canonical_payload()).hexdigest())
        authorization = replace(
            self.authorization,
            actions=("restore_manifest_owned_component", "restore_signed_release"),
            target_release_digest="a" * 64,
            target_plan_digest=plan.digest,
        )
        return plan, authorization

    def test_rollback_authority_cannot_be_journaled_before_restore_verification(self):
        plan, authorization = self._restore_plan_and_authorization()
        rollback_authorization = replace(
            authorization,
            actions=("rollback_restored_component",),
            payload_sha256="b" * 64,
        )
        with RecoveryExecutionJournal(self.path) as journal:
            journal.prepare(plan, authorization, now=self.now)
            with self.assertRaises(RecoveryJournalError):
                journal.record_authorization_initial(
                    plan.plan_id, rollback_authorization, now=self.now, rollback=True,
                )
            self.assertEqual(journal.authorization_history(plan.plan_id, rollback=True), ())
            self.assertTrue(journal.verify())
    def test_rollback_journal_records_ordered_events_without_mutating_verified_restore(self):
        plan, authorization = self._restore_plan_and_authorization()
        with RecoveryExecutionJournal(self.path) as journal:
            journal.prepare(plan, authorization, now=self.now)
            journal.transition_action(plan.plan_id, 0, "started", now=self.now)
            journal.record_restored_identity(
                plan.plan_id, 0, device=1, inode=22, size=8, mode=0o644,
                sha256=plan.items[0].expected_sha256, now=self.now,
            )
            journal.transition_action(plan.plan_id, 0, "completed", now=self.now)
            journal.transition_action(plan.plan_id, 0, "verified", now=self.now)
            rollback_authorization = replace(
                authorization,
                actions=("rollback_restored_component",),
                payload_sha256="a" * 64,
            )
            journal.record_authorization_initial(
                plan.plan_id, rollback_authorization, now=self.now, rollback=True,
            )
            journal.record_rollback_intent(plan.plan_id, 0, now=self.now)
            self.assertEqual(journal.rollback_state(plan.plan_id, 0), "intent")
            journal.record_rollback_moved(plan.plan_id, 0, now=self.now)
            self.assertEqual(journal.rollback_state(plan.plan_id, 0), "moved")
            journal.record_rollback_completed(plan.plan_id, 0, now=self.now)
            self.assertEqual(journal.rollback_state(plan.plan_id, 0), "completed")
            self.assertEqual(journal.snapshot(plan.plan_id).actions[0].status, "verified")
            self.assertTrue(journal.verify())
        with RecoveryExecutionJournal(self.path) as reopened:
            self.assertEqual(reopened.rollback_state(plan.plan_id, 0), "completed")
            self.assertTrue(reopened.verify())

    def test_rollback_journal_rejects_out_of_order_or_duplicate_events(self):
        plan, authorization = self._restore_plan_and_authorization()
        with RecoveryExecutionJournal(self.path) as journal:
            journal.prepare(plan, authorization, now=self.now)
            journal.transition_action(plan.plan_id, 0, "started", now=self.now)
            journal.record_restored_identity(
                plan.plan_id, 0, device=1, inode=22, size=8, mode=0o644,
                sha256=plan.items[0].expected_sha256, now=self.now,
            )
            journal.transition_action(plan.plan_id, 0, "completed", now=self.now)
            journal.transition_action(plan.plan_id, 0, "verified", now=self.now)
            rollback_authorization = replace(
                authorization,
                actions=("rollback_restored_component",),
                payload_sha256="a" * 64,
            )
            journal.record_authorization_initial(
                plan.plan_id, rollback_authorization, now=self.now, rollback=True,
            )
            with self.assertRaises(RecoveryJournalError):
                journal.record_rollback_moved(plan.plan_id, 0, now=self.now)
            journal.record_rollback_intent(plan.plan_id, 0, now=self.now)
            with self.assertRaises(RecoveryJournalError):
                journal.record_rollback_intent(plan.plan_id, 0, now=self.now)
            with self.assertRaises(RecoveryJournalError):
                journal.record_rollback_completed(plan.plan_id, 0, now=self.now)
            self.assertTrue(journal.verify())


if __name__ == "__main__":
    unittest.main()
