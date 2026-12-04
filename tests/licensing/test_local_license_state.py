import base64
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.licensing.lease import AUDIENCE, ISSUER, PRODUCT, TOKEN_TYPE, LicenseLeaseError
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

    def _signed_lease(self, device_id):
        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        now = 2_000_000_000
        payload = {
            "iss": ISSUER, "aud": AUDIENCE, "product": PRODUCT,
            "license_id": "lic_123", "jti": "lease_123", "account_id": "acct_123",
            "installation_id": "install-123", "device_id": device_id,
            "plan_id": "plan_pro", "iat": now - 60, "nbf": now - 60,
            "exp": now + 3600, "offline_until": now + 3600 + 72 * 3600,
        }
        def encode(value):
            return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")
        header = encode(json.dumps({
            "alg": "EdDSA", "typ": TOKEN_TYPE, "kid": "state-test"
        }, separators=(",", ":")).encode())
        body = encode(json.dumps(payload, separators=(",", ":")).encode())
        signing_input = (header + "." + body).encode("ascii")
        token = header + "." + body + "." + encode(private.sign(signing_input))
        return token, {"state-test": public}, now

    def test_only_verified_leases_are_cached_and_reverified(self):
        device_id = self.state.ensure_device_id()
        token, keys, now = self._signed_lease(device_id)
        verified = self.state.verify_and_store_lease(
            installation_id="install-123", token=token,
            trusted_public_keys=keys, now=now,
        )
        self.assertEqual(verified.status, "active")
        cached = self.state.verify_cached_lease(trusted_public_keys=keys, now=now + 10)
        self.assertEqual(cached.license_id, "lic_123")
        self.assertEqual(self.state.snapshot().last_seen_at, now + 10)

    def test_invalid_lease_is_not_cached(self):
        device_id = self.state.ensure_device_id()
        _, keys, now = self._signed_lease(device_id)
        with self.assertRaises(LicenseLeaseError):
            self.state.verify_and_store_lease(
                installation_id="install-123", token="not.a.valid.lease",
                trusted_public_keys=keys, now=now,
            )
        self.assertIsNone(self.state.snapshot().lease_token)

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
