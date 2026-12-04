from __future__ import annotations

import asyncio
import base64
import json
import unittest
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.licensing.activation import (
    CoreLicenseActivationClient, CoreLicenseActivationError,
)
from core.licensing.lease import AUDIENCE, ISSUER, PRODUCT, TOKEN_TYPE
from core.licensing.state import LocalLicenseStateStore
from core.secrets import InMemorySecretStore


class FakePlatformAPI:
    def __init__(self, installation_id, token, lease_id, key_id="test-key"):
        self.installation_id = installation_id
        self.token = token
        self.lease_id = lease_id
        self.key_id = key_id
        self.calls = []
        self.get_calls = []

    async def post_json(self, endpoint, payload, *, bearer_token, request_id=None):
        self.calls.append((endpoint, payload, bearer_token))
        if endpoint == "api/core/installations":
            return {"ok": True, "installation": {"id": self.installation_id}}
        if endpoint.endswith("/lease"):
            return {
                "ok": True, "product": "axyron-core",
                "token": self.token, "keyId": self.key_id, "leaseId": self.lease_id,
            }
        raise AssertionError("unexpected endpoint")

    async def get_json(self, endpoint, *, bearer_token, request_id=None):
        self.get_calls.append((endpoint, bearer_token))
        return {
            "ok": True, "installationStatus": "active", "entitlementActive": True,
            "leases": [{"id": self.lease_id, "status": "active"}],
        }


class CoreLicenseActivationTests(unittest.TestCase):
    def setUp(self):
        self.backend = InMemorySecretStore()
        self.state = LocalLicenseStateStore(self.backend)
        self.private = Ed25519PrivateKey.generate()
        self.public = self.private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.now = 2_000_000_000
        self.installation_id = str(uuid4())
        self.lease_id = str(uuid4())

    def tearDown(self):
        self.state.close()

    def signed_token(self, device_id):
        def b64(raw):
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        header = b64(json.dumps({
            "alg": "EdDSA", "typ": TOKEN_TYPE, "kid": "test-key",
        }, separators=(",", ":")).encode())
        claims = b64(json.dumps({
            "iss": ISSUER, "aud": AUDIENCE, "product": PRODUCT,
            "license_id": "subscription-1", "account_id": "account-1",
            "jti": self.lease_id,
            "installation_id": self.installation_id, "device_id": device_id,
            "plan_id": "core-pro", "iat": self.now - 30,
            "nbf": self.now - 30, "exp": self.now + 3600,
            "offline_until": self.now + 3600 + 72 * 3600,
        }, separators=(",", ":")).encode())
        message = (header + "." + claims).encode("ascii")
        return message.decode() + "." + b64(self.private.sign(message))

    def test_activate_registers_fetches_verifies_then_persists(self):
        device_id = self.state.ensure_device_id()
        token = self.signed_token(device_id)
        api = FakePlatformAPI(self.installation_id, token, self.lease_id)
        client = CoreLicenseActivationClient(api, self.state, trusted_public_keys={"test-key": self.public})
        result = asyncio.run(client.activate(
            bearer_token="short-lived-session", device_name="Workstation",
            platform="linux", core_version="1.2.3", now=self.now,
        ))
        self.assertEqual(result.installation_id, self.installation_id)
        self.assertEqual(result.lease.status, "active")
        self.assertEqual(self.state.snapshot().lease_token, token)
        self.assertEqual(api.calls[0][0], "api/core/installations")
        self.assertEqual(api.calls[1][0], f"api/core/installations/{self.installation_id}/lease")
        self.assertTrue(all(call[2] == "short-lived-session" for call in api.calls))
        self.assertEqual(api.get_calls, [(f"api/core/installations/{self.installation_id}/lease/status", "short-lived-session")])

    def test_untrusted_key_never_caches_lease(self):
        device_id = self.state.ensure_device_id()
        api = FakePlatformAPI(self.installation_id, self.signed_token(device_id), self.lease_id, key_id="unknown")
        client = CoreLicenseActivationClient(api, self.state, trusted_public_keys={"test-key": self.public})
        with self.assertRaises(CoreLicenseActivationError):
            asyncio.run(client.activate(
                bearer_token="session", device_name="Workstation",
                platform="linux", core_version="1.2.3", now=self.now,
            ))
        self.assertIsNone(self.state.snapshot().lease_token)

    def test_invalid_registration_inputs_fail_before_network(self):
        api = FakePlatformAPI(self.installation_id, "", self.lease_id)
        client = CoreLicenseActivationClient(api, self.state, trusted_public_keys={"test-key": self.public})
        with self.assertRaises(ValueError):
            asyncio.run(client.activate(
                bearer_token="session", device_name="Workstation",
                platform="android", core_version="1.2.3", now=self.now,
            ))
        self.assertEqual(api.calls, [])


if __name__ == "__main__":
    unittest.main()
