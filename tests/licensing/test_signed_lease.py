from __future__ import annotations

import base64
import json
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.licensing.lease import (
    ISSUER, AUDIENCE, PRODUCT, TOKEN_TYPE, LicenseLeaseError, verify_signed_lease,
    _decode_segment,
)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class SignedLeaseTests(unittest.TestCase):
    def setUp(self):
        self.private = Ed25519PrivateKey.generate()
        self.public = self.private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.keys = {"test-key-1": self.public}
        self.now = 2_000_000_000
        self.payload = {
            "iss": ISSUER, "aud": AUDIENCE, "product": PRODUCT,
            "license_id": "lic_123", "jti": "lease_123", "account_id": "acct_123",
            "installation_id": "inst_123", "device_id": "dev_123",
            "plan_id": "plan_pro", "iat": self.now - 60,
            "nbf": self.now - 60, "exp": self.now + 3600,
            "offline_until": self.now + 3600 + 72 * 3600,
        }

    def token(self, payload=None, *, header=None):
        header = header or {"alg": "EdDSA", "typ": TOKEN_TYPE, "kid": "test-key-1"}
        first = b64(json.dumps(header, separators=(",", ":")).encode())
        second = b64(json.dumps(payload if payload is not None else self.payload,
                                separators=(",", ":")).encode())
        signing_input = (first + "." + second).encode("ascii")
        return first + "." + second + "." + b64(self.private.sign(signing_input))

    def verify(self, token=None, **kwargs):
        return verify_signed_lease(
            token or self.token(), self.keys,
            expected_device_id="dev_123", expected_installation_id="inst_123",
            now=self.now, **kwargs,
        )

    def test_valid_signature_and_installation_binding(self):
        lease = self.verify()
        self.assertEqual(lease.status, "active")
        self.assertEqual(lease.license_id, "lic_123")
        self.assertEqual(lease.jti, "lease_123")

    def test_base64url_segments_must_be_canonical(self):
        self.assertEqual(_decode_segment("eA"), b"x")
        # Non-zero unused trailing bits decode to the same byte in permissive
        # decoders, but are not the canonical unpadded base64url encoding.
        with self.assertRaises(LicenseLeaseError):
            _decode_segment("eB")

    def test_tampering_unknown_key_and_wrong_device_fail_closed(self):
        token = self.token()
        parts = token.split(".")
        changed = parts[0] + "." + b64(b'{"tampered":true}') + "." + parts[2]
        with self.assertRaises(LicenseLeaseError):
            self.verify(changed)
        with self.assertRaises(LicenseLeaseError):
            verify_signed_lease(token, {}, expected_device_id="dev_123",
                                expected_installation_id="inst_123", now=self.now)
        with self.assertRaises(LicenseLeaseError):
            verify_signed_lease(token, self.keys, expected_device_id="other",
                                expected_installation_id="inst_123", now=self.now)

    def test_expired_lease_only_uses_grace_when_platform_is_unreachable(self):
        self.now = self.payload["exp"] + 1
        token = self.token()
        with self.assertRaises(LicenseLeaseError):
            self.verify(token)
        lease = self.verify(token, platform_unreachable=True)
        self.assertEqual(lease.status, "offline_grace")
        self.now = self.payload["offline_until"] + 1
        with self.assertRaises(LicenseLeaseError):
            self.verify(token, platform_unreachable=True)

    def test_expired_lease_can_be_verified_for_status_without_becoming_active(self):
        self.now = self.payload["exp"] + 1
        with self.assertRaises(LicenseLeaseError):
            self.verify()
        lease = self.verify(allow_expired=True)
        self.assertEqual(lease.status, "expired")
        self.assertEqual(lease.jti, "lease_123")

    def test_rejects_clock_rollback_and_excessive_grace(self):
        with self.assertRaises(LicenseLeaseError):
            self.verify(last_seen_at=self.now + 600)
        payload = dict(self.payload, offline_until=self.payload["exp"] + 721 * 3600)
        with self.assertRaises(LicenseLeaseError):
            self.verify(self.token(payload))

    def test_rejects_duplicate_claims_and_wrong_header_algorithm(self):
        first = b64(json.dumps({"alg": "EdDSA", "typ": TOKEN_TYPE, "kid": "test-key-1"}).encode())
        duplicate_payload = b64(b'{"iss":"x","iss":"y"}')
        signing_input = (first + "." + duplicate_payload).encode("ascii")
        token = first + "." + duplicate_payload + "." + b64(self.private.sign(signing_input))
        with self.assertRaises(LicenseLeaseError):
            self.verify(token)
        bad = self.token(header={"alg": "none", "typ": TOKEN_TYPE, "kid": "test-key-1"})
        with self.assertRaises(LicenseLeaseError):
            self.verify(bad)


if __name__ == "__main__":
    unittest.main()
