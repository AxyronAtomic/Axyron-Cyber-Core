import tempfile
import unittest
from pathlib import Path

from core.licensing.state import LocalLicenseStateStore
from core.secrets import EncryptedFileSecretStore, InMemorySecretStore


class LocalLicenseStateTests(unittest.TestCase):
    def setUp(self):
        self.backend = InMemorySecretStore()
        self.state = LocalLicenseStateStore(self.backend)

    def tearDown(self):
        self.state.close()

    def test_device_identity_is_stable_and_persisted(self):
        device_id = self.state.ensure_device_id()
        self.assertTrue(device_id)
        reopened = LocalLicenseStateStore(self.backend)
        self.assertEqual(reopened.ensure_device_id(), device_id)

    def test_lease_and_installation_are_persisted_without_plain_config(self):
        self.state.ensure_device_id()
        self.state.save_lease(installation_id="install-123", token="signed.lease.token")
        snapshot = self.state.snapshot()
        self.assertEqual(snapshot.installation_id, "install-123")
        self.assertEqual(snapshot.lease_token, "signed.lease.token")
        self.assertEqual(snapshot.last_seen_at, 0)

    def test_verified_time_is_monotonic(self):
        self.state.ensure_device_id()
        self.state.record_verified_time(1_800_000_000)
        with self.assertRaises(ValueError):
            self.state.record_verified_time(1_799_999_999)
        self.assertEqual(self.state.snapshot().last_seen_at, 1_800_000_000)

    def test_clear_lease_preserves_device_identity_and_clock(self):
        device_id = self.state.ensure_device_id()
        self.state.save_lease(installation_id="install-123", token="signed.lease.token")
        self.state.record_verified_time(1_800_000_000)
        self.state.clear_lease()
        snapshot = self.state.snapshot()
        self.assertEqual(snapshot.device_id, device_id)
        self.assertIsNone(snapshot.installation_id)
        self.assertIsNone(snapshot.lease_token)
        self.assertEqual(snapshot.last_seen_at, 1_800_000_000)

    def test_rejects_partial_lease_state(self):
        with self.assertRaises(ValueError):
            self.state.save_lease(installation_id="install-123", token=" ")

    def test_encrypted_file_backend_survives_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "secrets.sqlite3"
            key = Path(tmp) / "secrets.key"
            backend = EncryptedFileSecretStore(db, key_path=key)
            first = LocalLicenseStateStore(backend)
            device_id = first.ensure_device_id()
            first.save_lease(installation_id="install-456", token="private.signed.lease")
            first.record_verified_time(1_800_000_000)
            first.close()
            backend.close()

            reopened_backend = EncryptedFileSecretStore(db, key_path=key)
            reopened = LocalLicenseStateStore(reopened_backend)
            snapshot = reopened.snapshot()
            self.assertEqual(snapshot.device_id, device_id)
            self.assertEqual(snapshot.installation_id, "install-456")
            self.assertEqual(snapshot.lease_token, "private.signed.lease")
            self.assertEqual(snapshot.last_seen_at, 1_800_000_000)
            reopened.close()
            reopened_backend.close()
            self.assertNotIn(b"private.signed.lease", db.read_bytes())


if __name__ == "__main__":
    unittest.main()
