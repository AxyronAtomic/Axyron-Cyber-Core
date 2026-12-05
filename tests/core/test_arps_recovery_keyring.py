from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.protection.recovery_keyring import (
    RecoveryKeyringError,
    RecoveryKeyringVerifier,
    RecoveryKeyringVersionStore,
)


class RecoveryKeyringTests(unittest.TestCase):
    def setUp(self):
        self.root = Ed25519PrivateKey.generate()
        self.admin = Ed25519PrivateKey.generate()
        self.now = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
        self.root_public = self.root.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.admin_public = self.admin.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.payload = {
            "schema_version": 1,
            "keyring_version": 1,
            "issued_at": (self.now - timedelta(minutes=1)).isoformat(),
            "expires_at": (self.now + timedelta(days=30)).isoformat(),
            "keys": [{
                "key_id": "admin-2026",
                "public_key": base64.b64encode(self.admin_public).decode("ascii"),
                "not_before": (self.now - timedelta(days=1)).isoformat(),
                "expires_at": (self.now + timedelta(days=10)).isoformat(),
                "revoked_at": None,
            }],
        }

    def document(self, payload=None, *, signer=None):
        body = dict(self.payload if payload is None else payload)
        canonical = json.dumps(
            body, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("utf-8")
        signature = (signer or self.root).sign(canonical)
        return json.dumps({**body, "signature": base64.b64encode(signature).decode("ascii")})

    def verify(self, document):
        return RecoveryKeyringVerifier().verify(
            document, root_public_key=self.root_public, now=self.now,
        )

    def test_valid_root_signed_keyring_returns_trusted_key_metadata(self):
        version, digest, keys = self.verify(self.document())
        self.assertEqual(version, 1)
        self.assertEqual(len(digest), 64)
        self.assertEqual(keys["admin-2026"].public_key, self.admin_public)
        self.assertEqual(keys["admin-2026"].expires_at, self.now + timedelta(days=10))

    def test_key_purpose_is_explicit_and_malformed_purpose_is_rejected(self):
        release_key = Ed25519PrivateKey.generate().public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        release_entry = {
            "key_id": "release-2026",
            "public_key": base64.b64encode(release_key).decode("ascii"),
            "not_before": (self.now - timedelta(days=1)).isoformat(),
            "expires_at": (self.now + timedelta(days=10)).isoformat(),
            "revoked_at": None,
            "purpose": "release_signing",
        }
        _, _, keys = self.verify(self.document(dict(self.payload, keys=[release_entry])))
        self.assertEqual(keys["release-2026"].purpose, "release_signing")
        malformed = dict(self.payload, keys=[dict(self.payload["keys"][0], purpose=[])])
        with self.assertRaises(RecoveryKeyringError):
            self.verify(self.document(malformed))

    def test_rejects_invalid_root_signature_and_unknown_fields(self):
        with self.assertRaises(RecoveryKeyringError):
            self.verify(self.document(signer=Ed25519PrivateKey.generate()))
        altered = dict(self.payload, injected=True)
        with self.assertRaises(RecoveryKeyringError):
            self.verify(self.document(altered))

    def test_rejects_duplicate_json_keys_and_duplicate_key_ids(self):
        valid = self.document()
        duplicate_json = valid.replace('"schema_version": 1', '"schema_version": 1, "schema_version": 1', 1)
        with self.assertRaises(RecoveryKeyringError):
            self.verify(duplicate_json)
        entries = self.payload["keys"] + [dict(self.payload["keys"][0])]
        with self.assertRaises(RecoveryKeyringError):
            self.verify(self.document(dict(self.payload, keys=entries)))

    def test_rejects_bad_public_key_encoding_and_reused_key_material(self):
        bad = dict(self.payload, keys=[dict(self.payload["keys"][0], public_key="%%%")])
        with self.assertRaises(RecoveryKeyringError):
            self.verify(self.document(bad))
        duplicate = dict(self.payload, keys=[
            dict(self.payload["keys"][0], key_id="admin-a"),
            dict(self.payload["keys"][0], key_id="admin-b"),
        ])
        with self.assertRaises(RecoveryKeyringError):
            self.verify(self.document(duplicate))

    def test_rejects_invalid_keyring_and_key_time_windows(self):
        expired = dict(self.payload, expires_at=(self.now - timedelta(seconds=1)).isoformat())
        bad_key = dict(self.payload, keys=[
            dict(self.payload["keys"][0], expires_at=(self.now - timedelta(days=2)).isoformat())
        ])
        for payload in (expired, bad_key):
            with self.subTest(payload=payload), self.assertRaises(RecoveryKeyringError):
                self.verify(self.document(payload))

    def test_rejects_future_issue_and_oversized_validity_window(self):
        future = dict(self.payload, issued_at=(self.now + timedelta(minutes=2)).isoformat())
        long = dict(self.payload, expires_at=(self.now + timedelta(days=91)).isoformat())
        for payload in (future, long):
            with self.subTest(payload=payload), self.assertRaises(RecoveryKeyringError):
                self.verify(self.document(payload))

    def test_version_store_rejects_rollback_and_version_reuse(self):
        with tempfile.TemporaryDirectory() as directory:
            store = RecoveryKeyringVersionStore(Path(directory) / "keyring.sqlite")
            store.accept(2, "a" * 64)
            store.accept(2, "a" * 64)
            with self.assertRaises(RecoveryKeyringError):
                store.accept(1, "b" * 64)
            with self.assertRaises(RecoveryKeyringError):
                store.accept(2, "b" * 64)
            store.accept(3, "c" * 64)
            store.close()

    def test_verify_and_accept_persists_version_before_returning_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            store = RecoveryKeyringVersionStore(Path(directory) / "keyring.sqlite")
            verifier = RecoveryKeyringVerifier()
            keys = verifier.verify_and_accept(
                self.document(),
                root_public_key=self.root_public,
                version_store=store,
                now=self.now,
            )
            self.assertIn("admin-2026", keys)
            rollback = dict(self.payload, keyring_version=0)
            with self.assertRaises(RecoveryKeyringError):
                verifier.verify_and_accept(
                    self.document(rollback),
                    root_public_key=self.root_public,
                    version_store=store,
                    now=self.now,
                )
            store.close()

    def test_version_store_persists_across_reopen(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "keyring.sqlite"
            first = RecoveryKeyringVersionStore(path)
            first.accept(4, "d" * 64)
            first.close()
            second = RecoveryKeyringVersionStore(path)
            with self.assertRaises(RecoveryKeyringError):
                second.accept(3, "e" * 64)
            second.close()


if __name__ == "__main__":
    unittest.main()
