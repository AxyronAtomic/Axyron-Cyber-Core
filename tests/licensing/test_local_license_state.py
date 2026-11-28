import unittest

from core.licensing.state import LocalLicenseStateStore
from core.secrets import InMemorySecretStore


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


if __name__ == "__main__":
    unittest.main()
