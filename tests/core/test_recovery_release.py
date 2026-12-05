from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.integrity.guardian import IntegrityEntry, IntegrityManifest
from core.protection.recovery_release import (
    RecoveryReleaseFile,
    RecoveryReleaseManifest,
    RecoveryReleaseManifestError,
    verify_staged_release_file,
)


class RecoveryReleaseManifestTests(unittest.TestCase):
    def setUp(self):
        self.private = Ed25519PrivateKey.generate()
        self.public = self.private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.payload = b"trusted release component"
        self.entry = RecoveryReleaseFile(
            path="bin/core.bin",
            sha256=hashlib.sha256(self.payload).hexdigest(),
            size=len(self.payload),
            mode=0o755,
        )
        self.integrity = IntegrityManifest(
            version="1.2.3",
            entries=(IntegrityEntry(self.entry.path, self.entry.sha256),),
            signature=base64.b64encode(b"x" * 64).decode("ascii"),
        )
        unsigned = RecoveryReleaseManifest(
            schema="axyron-recovery-release-v1",
            key_id="release-key-1",
            release_id="release-1.2.3",
            version="1.2.3",
            integrity_manifest_sha256=hashlib.sha256(self.integrity.signing_payload()).hexdigest(),
            issued_at=self.now,
            expires_at=self.now + timedelta(days=7),
            files=(self.entry,),
            signature=base64.b64encode(b"x" * 64).decode("ascii"),
        )
        signature = base64.b64encode(self.private.sign(unsigned.signing_payload())).decode("ascii")
        self.manifest = replace(unsigned, signature=signature)

    def test_verifies_signature_key_id_and_integrity_binding(self):
        self.assertTrue(self.manifest.verify_signature(self.public, expected_key_id="release-key-1", now=self.now))
        self.assertFalse(self.manifest.verify_signature(self.public, expected_key_id="other-key", now=self.now))
        self.assertTrue(self.manifest.verify_integrity_binding(self.integrity))

    def test_rejects_expired_manifest(self):
        self.assertFalse(self.manifest.verify_signature(
            self.public, expected_key_id="release-key-1", now=self.now + timedelta(days=8),
        ))

    def test_rejects_signature_tampering(self):
        changed = replace(self.manifest, version="9.9.9")
        self.assertFalse(changed.verify_signature(
            self.public, expected_key_id="release-key-1", now=self.now,
        ))

    def test_rejects_integrity_manifest_mismatch(self):
        other = IntegrityManifest(
            version="1.2.3",
            entries=(IntegrityEntry("bin/core.bin", "0" * 64),),
            signature=base64.b64encode(b"x" * 64).decode("ascii"),
        )
        self.assertFalse(self.manifest.verify_integrity_binding(other))

    def test_parser_rejects_duplicate_keys_and_unknown_fields(self):
        raw = json.dumps({
            "schema": "axyron-recovery-release-v1", "key_id": "release-key-1",
            "release_id": "release-1.2.3", "version": "1.2.3",
            "integrity_manifest_sha256": "0" * 64, "issued_at": self.now.isoformat(),
            "expires_at": None, "files": [], "signature": "x",
        })
        with self.assertRaises(RecoveryReleaseManifestError):
            RecoveryReleaseManifest.parse(raw[:-1] + ',"unexpected":true}')
        with self.assertRaises(RecoveryReleaseManifestError):
            RecoveryReleaseManifest.parse('{"schema":"a","schema":"b"}')

    def test_rejects_unsafe_paths_modes_and_sizes(self):
        with self.assertRaises(RecoveryReleaseManifestError):
            RecoveryReleaseFile("../outside", "0" * 64, 1, 0o644)
        with self.assertRaises(RecoveryReleaseManifestError):
            RecoveryReleaseFile("bin/core", "0" * 64, 1, 0o666)
        with self.assertRaises(RecoveryReleaseManifestError):
            RecoveryReleaseFile("bin/core", "0" * 64, True, 0o644)

    @unittest.skipUnless(os.name == "posix", "descriptor-relative staged verification requires POSIX")
    def test_verifies_staged_file_hash_size_and_regular_file_type(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "bin" / "core.bin"
            target.parent.mkdir()
            target.write_bytes(self.payload)
            verify_staged_release_file(root, self.entry)
            target.write_bytes(b"tampered")
            with self.assertRaises(RecoveryReleaseManifestError):
                verify_staged_release_file(root, self.entry)

    @unittest.skipUnless(os.name == "posix", "symlink test requires POSIX")
    def test_refuses_symlinked_staged_artifact(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            outside = root.parent / (root.name + "-outside")
            outside.write_bytes(self.payload)
            try:
                link = root / "core.bin"
                link.symlink_to(outside)
                entry = replace(self.entry, path="core.bin")
                with self.assertRaises(RecoveryReleaseManifestError):
                    verify_staged_release_file(root, entry)
            finally:
                outside.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
