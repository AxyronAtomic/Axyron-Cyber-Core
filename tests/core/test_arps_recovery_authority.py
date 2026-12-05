from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.protection.recovery_authority import (
    RecoveryAuthorizationError,
    RecoveryAuthorizationVerifier,
    RecoveryTrustedKey,
)


class RecoveryAuthorizationVerifierTests(unittest.TestCase):
    def setUp(self):
        self.private_key = Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.now = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
        self.payload = {
            "schema_version": 1,
            "key_id": "recovery-admin-2026",
            "device_id": "device-test-01",
            "installation_id": "install-test-01",
            "incident_id": "incident-test-01",
            "nonce": "A" * 43,
            "issued_at": self.now.isoformat(),
            "expires_at": (self.now + timedelta(minutes=5)).isoformat(),
            "actions": ["revalidate_installation"],
            "recovery_sequence": 7,
        }

    def _document(self, payload=None, *, signer=None):
        body = dict(self.payload if payload is None else payload)
        canonical = json.dumps(
            body, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("utf-8")
        key = signer or self.private_key
        signature = base64.b64encode(key.sign(canonical)).decode("ascii")
        return json.dumps({**body, "signature": signature})

    def _verify(self, document, **overrides):
        args = {
            "trusted_keyring": {"recovery-admin-2026": self.public_key},
            "expected_device_id": "device-test-01",
            "expected_installation_id": "install-test-01",
            "expected_incident_id": "incident-test-01",
            "expected_nonce": "A" * 43,
            "minimum_recovery_sequence": 7,
            "now": self.now,
        }
        args.update(overrides)
        return RecoveryAuthorizationVerifier().verify(document, **args)

    def test_valid_signature_and_scope_returns_verified_claims(self):
        verified = self._verify(self._document())
        self.assertEqual(verified.key_id, "recovery-admin-2026")
        self.assertEqual(verified.actions, ("revalidate_installation",))
        self.assertEqual(verified.recovery_sequence, 7)
        self.assertEqual(len(verified.payload_sha256), 64)

    def test_rejects_wrong_device_installation_or_incident(self):
        document = self._document()
        for field, value in (
            ("expected_device_id", "other-device"),
            ("expected_installation_id", "other-installation"),
            ("expected_incident_id", "other-incident"),
        ):
            with self.subTest(field=field), self.assertRaises(RecoveryAuthorizationError):
                self._verify(document, **{field: value})

    def test_rejects_wrong_or_malformed_nonce(self):
        with self.assertRaises(RecoveryAuthorizationError):
            self._verify(self._document(), expected_nonce="B" * 43)
        payload = dict(self.payload, nonce="short")
        with self.assertRaises(RecoveryAuthorizationError):
            self._verify(self._document(payload))

    def test_rejects_expired_future_and_excessive_lifetime(self):
        expired = dict(self.payload, expires_at=(self.now - timedelta(seconds=1)).isoformat())
        future = dict(self.payload, issued_at=(self.now + timedelta(minutes=1)).isoformat())
        long_lived = dict(self.payload, expires_at=(self.now + timedelta(minutes=11)).isoformat())
        for payload in (expired, future, long_lived):
            with self.subTest(payload=payload), self.assertRaises(RecoveryAuthorizationError):
                self._verify(self._document(payload))

    def test_rejects_unknown_duplicate_and_unsupported_actions(self):
        unknown = dict(self.payload, unrestricted=True)
        unsupported = dict(self.payload, actions=["delete_user_data"])
        duplicate = dict(self.payload, actions=["revalidate_installation", "revalidate_installation"])
        for payload in (unknown, unsupported, duplicate):
            with self.subTest(payload=payload), self.assertRaises(RecoveryAuthorizationError):
                self._verify(self._document(payload))
        raw = self._document().replace('"key_id":', '"key_id":"duplicate","key_id":', 1)
        with self.assertRaises(RecoveryAuthorizationError):
            self._verify(raw)

    def test_rejects_stale_sequence_and_bad_target_digest(self):
        stale = dict(self.payload, recovery_sequence=6)
        bad_digest = dict(self.payload, target_release_digest="not-a-digest")
        for payload in (stale, bad_digest):
            with self.subTest(payload=payload), self.assertRaises(RecoveryAuthorizationError):
                self._verify(self._document(payload))

    def test_rejects_untrusted_key_and_modified_signature(self):
        other = Ed25519PrivateKey.generate()
        with self.assertRaises(RecoveryAuthorizationError):
            self._verify(self._document(), trusted_keyring={
                "recovery-admin-2026": other.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
            })
        document = self._document().replace('"revalidate_installation"', '"restore_signed_release"')
        with self.assertRaises(RecoveryAuthorizationError):
            self._verify(document)


    def test_trusted_key_validity_rotation_and_revocation_metadata(self):
        active = RecoveryTrustedKey(
            public_key=self.public_key,
            not_before=self.now - timedelta(days=1),
            expires_at=self.now + timedelta(days=1),
        )
        verified = self._verify(
            self._document(),
            trusted_keyring={"recovery-admin-2026": active},
        )
        self.assertEqual(verified.key_id, "recovery-admin-2026")
        self.assertEqual(verified.expires_at, self.now + timedelta(minutes=5))

        revoked = RecoveryTrustedKey(
            public_key=self.public_key,
            not_before=self.now - timedelta(days=1),
            revoked_at=self.now - timedelta(seconds=1),
        )
        not_yet_active = RecoveryTrustedKey(
            public_key=self.public_key,
            not_before=self.now + timedelta(seconds=1),
        )
        expired = RecoveryTrustedKey(
            public_key=self.public_key,
            not_before=self.now - timedelta(days=1),
            expires_at=self.now,
        )
        for key in (revoked, not_yet_active, expired):
            with self.subTest(key=key), self.assertRaises(RecoveryAuthorizationError):
                self._verify(
                    self._document(),
                    trusted_keyring={"recovery-admin-2026": key},
                )

    def test_trusted_key_requires_utc_validity_metadata(self):
        invalid = RecoveryTrustedKey(
            public_key=self.public_key,
            not_before=datetime(2026, 12, 5, 12, 0),
        )
        with self.assertRaises(RecoveryAuthorizationError):
            self._verify(
                self._document(),
                trusted_keyring={"recovery-admin-2026": invalid},
            )

    def test_verifier_does_not_claim_to_consume_nonce(self):
        first = self._verify(self._document())
        second = self._verify(self._document())
        self.assertEqual(first.nonce, second.nonce)
        # Durable one-time consumption is intentionally a separate, mandatory gate.

if __name__ == "__main__":
    unittest.main()
