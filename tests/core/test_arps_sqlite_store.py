from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from core.protection.sqlite_store import ARPSStateIntegrityError, ARPSStateStore
from core.protection.state_machine import ARPSEvent, ARPSState, InvalidARPSTransition


class ARPSStateStoreTests(unittest.TestCase):
    def test_initial_state_is_unverified_and_persists_across_reopen(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "arps.sqlite3"
            with ARPSStateStore(path) as store:
                self.assertEqual(store.state, ARPSState.UNVERIFIED)
                self.assertTrue(store.verify())
                self.assertEqual(store.history(), ())
            with ARPSStateStore(path) as reopened:
                self.assertEqual(reopened.state, ARPSState.UNVERIFIED)
                self.assertEqual(reopened.history(), ())

    def test_transition_is_atomic_and_survives_reopen(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "arps.sqlite3"
            with ARPSStateStore(path) as store:
                self.assertEqual(
                    store.transition(ARPSEvent.INITIAL_VERIFICATION_PASSED),
                    ARPSState.NORMAL,
                )
                self.assertTrue(store.verify())
                self.assertEqual(len(store.history()), 1)
            with ARPSStateStore(path) as reopened:
                self.assertEqual(reopened.state, ARPSState.NORMAL)
                event = reopened.history()[0]
                self.assertEqual(event.from_state, ARPSState.UNVERIFIED)
                self.assertEqual(event.to_state, ARPSState.NORMAL)

    def test_invalid_transition_does_not_mutate_persisted_state(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "arps.sqlite3"
            with ARPSStateStore(path) as store:
                with self.assertRaises(InvalidARPSTransition):
                    store.transition(ARPSEvent.CLEANUP_PLAN_VERIFIED)
                self.assertEqual(store.state, ARPSState.UNVERIFIED)
                self.assertEqual(store.history(), ())

    def test_expected_state_precondition_prevents_stale_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "arps.sqlite3"
            with ARPSStateStore(path) as first, ARPSStateStore(path) as second:
                first.transition(ARPSEvent.INITIAL_VERIFICATION_PASSED)
                with self.assertRaisesRegex(RuntimeError, "expected-state"):
                    second.transition(
                        ARPSEvent.PLATFORM_UNAVAILABLE_WITH_VALID_LEASE,
                        expected_state=ARPSState.UNVERIFIED,
                    )
                self.assertEqual(first.state, ARPSState.NORMAL)

    def test_two_instances_serialize_transitions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "arps.sqlite3"
            with ARPSStateStore(path) as first, ARPSStateStore(path) as second:
                first.transition(ARPSEvent.INITIAL_VERIFICATION_PASSED)
                second.transition(ARPSEvent.PLATFORM_UNAVAILABLE_WITH_VALID_LEASE)
                self.assertEqual(first.state, ARPSState.OFFLINE_LEASE)
                self.assertEqual(len(second.history()), 2)

    def test_event_id_cannot_be_reused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "arps.sqlite3"
            with ARPSStateStore(path) as store:
                store.transition(ARPSEvent.INITIAL_VERIFICATION_PASSED, event_id="event-1")
                store.transition(ARPSEvent.PLATFORM_UNAVAILABLE_WITH_VALID_LEASE)
                with self.assertRaises(sqlite3.IntegrityError):
                    store.transition(ARPSEvent.PLATFORM_RESTORED_LICENSE_VALID, event_id="event-1")
                self.assertEqual(store.state, ARPSState.OFFLINE_LEASE)

    def test_tampered_event_is_detected_and_transitions_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "arps.sqlite3"
            store = ARPSStateStore(path)
            store.transition(ARPSEvent.INITIAL_VERIFICATION_PASSED)
            store.close()
            connection = sqlite3.connect(path)
            connection.execute("UPDATE arps_events SET to_state='lockdown' WHERE sequence=1")
            connection.commit()
            connection.close()
            with ARPSStateStore(path) as reopened:
                with self.assertRaises(ARPSStateIntegrityError):
                    _ = reopened.state
                with self.assertRaises(ARPSStateIntegrityError):
                    reopened.transition(ARPSEvent.LICENSE_UNVERIFIABLE)

    def test_snapshot_tampering_is_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "arps.sqlite3"
            store = ARPSStateStore(path)
            store.transition(ARPSEvent.INITIAL_VERIFICATION_PASSED)
            store.close()
            connection = sqlite3.connect(path)
            connection.execute("UPDATE arps_snapshot SET state='lockdown' WHERE singleton=1")
            connection.commit()
            connection.close()
            with ARPSStateStore(path) as reopened:
                with self.assertRaises(ARPSStateIntegrityError):
                    reopened.verify()

    def test_symlink_database_path_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.sqlite3"
            target.touch()
            link = root / "link.sqlite3"
            link.symlink_to(target)
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                ARPSStateStore(link)

    def test_recovery_completion_event_requires_manager_capability(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "arps.sqlite3"
            with ARPSStateStore(path) as store:
                store.transition(ARPSEvent.INITIAL_TAMPER_CONFIRMED)
                store.transition(ARPSEvent.LOCKDOWN_APPLIED)
                store.transition(ARPSEvent.RECOVERY_CHALLENGE_ISSUED)
                with self.assertRaisesRegex(PermissionError, "RecoveryManager completion gate"):
                    store.transition(ARPSEvent.RECOVERY_ACTIONS_COMPLETED)
                self.assertEqual(store.state, ARPSState.RECOVERY_PENDING)
                self.assertEqual(len(store.history()), 3)

    def test_recovery_path_does_not_accept_unknown_events(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "arps.sqlite3"
            with ARPSStateStore(path) as store:
                with self.assertRaises(TypeError):
                    store.transition("recovery_authorized")  # type: ignore[arg-type]
                self.assertEqual(store.state, ARPSState.UNVERIFIED)


if __name__ == "__main__":
    unittest.main()
