from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.protection.recovery_authority import RecoveryAuthorizationVerifier
from core.protection.recovery_store import RecoveryChallengeError, RecoveryChallengeStore


class RecoveryChallengeStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "recovery.sqlite3"
        self.now = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
        self.private_key = Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.store = RecoveryChallengeStore(self.db)
        self.addCleanup(self.store.close)

    def _authorization(self, challenge, **overrides):
        payload = {
            "schema_version": 1,
            "key_id": "admin-key",
            "device_id": challenge.device_id,
            "installation_id": challenge.installation_id,
            "incident_id": challenge.incident_id,
            "nonce": challenge.nonce,
            "issued_at": (challenge.issued_at + timedelta(seconds=1)).isoformat(),
            "expires_at": (challenge.expires_at - timedelta(seconds=1)).isoformat(),
            "actions": ["revalidate_installation"],
            "recovery_sequence": challenge.recovery_sequence,
        }
        payload.update(overrides)
        canonical = json.dumps(
            payload, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("utf-8")
        signature = base64.b64encode(self.private_key.sign(canonical)).decode("ascii")
        document = json.dumps({**payload, "signature": signature})
        return document

    def _issue(self, **kwargs):
        values = {
            "device_id": "device-1",
            "installation_id": "install-1",
            "incident_id": "incident-1",
            "recovery_sequence": 9,
            "now": self.now,
        }
        values.update(kwargs)
        return self.store.issue(**values)

    def test_issues_persisted_challenge_and_consumes_once(self):
        challenge = self._issue()
        authorization = self._authorization(challenge)
        self.store.consume(authorization, verifier=RecoveryAuthorizationVerifier(), trusted_keyring={"admin-key": self.public_key}, now=self.now + timedelta(seconds=2))
        with self.assertRaises(RecoveryChallengeError):
            self.store.consume(authorization, verifier=RecoveryAuthorizationVerifier(), trusted_keyring={"admin-key": self.public_key}, now=self.now + timedelta(seconds=3))

    def test_challenge_survives_store_reopen(self):
        challenge = self._issue()
        authorization = self._authorization(challenge)
        self.store.close()
        reopened = RecoveryChallengeStore(self.db)
        try:
            reopened.consume(authorization, verifier=RecoveryAuthorizationVerifier(), trusted_keyring={"admin-key": self.public_key}, now=self.now + timedelta(seconds=2))
            with self.assertRaises(RecoveryChallengeError):
                reopened.consume(authorization, verifier=RecoveryAuthorizationVerifier(), trusted_keyring={"admin-key": self.public_key}, now=self.now + timedelta(seconds=3))
        finally:
            reopened.close()

    def test_rejects_mismatched_authorization_scope_and_sequence(self):
        challenge = self._issue()
        cases = (
            {"device_id": "other-device"},
            {"installation_id": "other-install"},
            {"incident_id": "other-incident"},
            {"recovery_sequence": 10},
        )
        for overrides in cases:
            document = self._authorization(challenge, **overrides)
            with self.subTest(overrides=overrides), self.assertRaises(RecoveryChallengeError):
                self.store.consume(
                    document,
                    verifier=RecoveryAuthorizationVerifier(),
                    trusted_keyring={"admin-key": self.public_key},
                    now=self.now + timedelta(seconds=2),
                )


    def test_rejects_expired_and_not_yet_issued_challenges(self):
        expired = self._issue(ttl_seconds=10)
        expired_document = self._authorization(expired)
        with self.assertRaises(RecoveryChallengeError):
            self.store.consume(
                expired_document,
                verifier=RecoveryAuthorizationVerifier(),
                trusted_keyring={"admin-key": self.public_key},
                now=self.now + timedelta(seconds=11),
            )
        future = self._issue(
            device_id="device-2", installation_id="install-2",
            incident_id="incident-2", now=self.now + timedelta(minutes=1),
        )
        future_document = self._authorization(future)
        with self.assertRaises(RecoveryChallengeError):
            self.store.consume(
                future_document,
                verifier=RecoveryAuthorizationVerifier(),
                trusted_keyring={"admin-key": self.public_key},
                now=self.now + timedelta(seconds=2),
            )

    def test_two_connections_cannot_consume_the_same_nonce_twice(self):
        challenge = self._issue()
        document = self._authorization(challenge)
        other_store = RecoveryChallengeStore(self.db)
        self.addCleanup(other_store.close)

        def attempt(store):
            try:
                store.consume(
                    document,
                    verifier=RecoveryAuthorizationVerifier(),
                    trusted_keyring={"admin-key": self.public_key},
                    now=self.now + timedelta(seconds=2),
                )
                return "consumed"
            except RecoveryChallengeError:
                return "rejected"

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, (self.store, other_store)))
        self.assertCountEqual(results, ["consumed", "rejected"])

    def test_rejects_invalid_ttl_and_naive_clock(self):
        with self.assertRaises(ValueError):
            self._issue(ttl_seconds=301)
        with self.assertRaises(ValueError):
            self._issue(now=datetime(2026, 12, 5, 12, 0))

if __name__ == "__main__":
    unittest.main()
