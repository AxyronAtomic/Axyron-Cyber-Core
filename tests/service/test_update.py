from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.service.update import (
    ReleaseArtifact,
    ReleaseManifest,
    read_manifest,
    write_manifest,
)


class UpdateTests(unittest.TestCase):
    def _signed_manifest(self, *, version: str = "1.0.0") -> tuple[ReleaseManifest, Ed25519PrivateKey]:
        key = Ed25519PrivateKey.generate()
        unsigned = ReleaseManifest(
            version=version,
            artifacts=(
                ReleaseArtifact(
                    artifact="packages/core.whl",
                    sha256=hashlib.sha256(b"release-bytes").hexdigest(),
                ),
            ),
        )
        signature = base64.b64encode(key.sign(unsigned.signing_payload())).decode("ascii")
        return ReleaseManifest(
            version=unsigned.version,
            artifacts=unsigned.artifacts,
            signature=signature,
        ), key

    def test_manifest_roundtrip_and_sha(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "a.bin"
            artifact.write_bytes(b"abc")
            digest = hashlib.sha256(b"abc").hexdigest()
            manifest = ReleaseManifest(
                version="1.0.0",
                artifacts=(ReleaseArtifact(artifact="a.bin", sha256=digest),),
            )
            path = write_manifest(Path(directory) / "manifest.json", manifest)
            loaded = read_manifest(path)
            self.assertEqual(manifest, loaded)
            self.assertTrue(loaded.verify_sha256(artifact))
            artifact.write_bytes(b"abcd")
            self.assertFalse(loaded.verify_sha256(artifact))

    def test_signed_manifest_verifies_with_pem_and_raw_public_key(self):
        manifest, private_key = self._signed_manifest()
        public_key = private_key.public_key()
        pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        raw = public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.assertTrue(manifest.verify_signature(pem))
        self.assertTrue(manifest.verify_signature(raw))

    def test_signature_rejects_tampered_metadata_and_wrong_key(self):
        manifest, private_key = self._signed_manifest()
        tampered = ReleaseManifest(
            version="2.0.0",
            artifacts=manifest.artifacts,
            signature=manifest.signature,
        )
        other_key = Ed25519PrivateKey.generate().public_key()
        self.assertFalse(tampered.verify_signature(
            private_key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ))
        self.assertFalse(manifest.verify_signature(
            other_key.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ))

    def test_missing_and_noncanonical_signatures_fail_closed(self):
        manifest, private_key = self._signed_manifest()
        public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        unsigned = ReleaseManifest(version=manifest.version, artifacts=manifest.artifacts)
        self.assertFalse(unsigned.verify_signature(public_key))
        malformed = ReleaseManifest(
            version=manifest.version,
            artifacts=manifest.artifacts,
            signature=(manifest.signature or "") + "!",
        )
        self.assertFalse(malformed.verify_signature(public_key))

    def test_duplicate_json_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text(
                '{"version":"1.0.0","version":"2.0.0","artifacts":['
                '{"artifact":"a.bin","sha256":"' + ("a" * 64) + '"}]}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                read_manifest(path)

    def test_unknown_manifest_and_artifact_fields_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text(
                '{"version":"1.0.0","signature":null,"unexpected":true,'
                '"artifacts":[{"artifact":"a.bin","sha256":"' + ("a" * 64) + '"}]}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "unsupported top-level"):
                read_manifest(path)
            path.write_text(
                '{"version":"1.0.0","signature":null,"artifacts":['
                '{"artifact":"a.bin","sha256":"' + ("a" * 64) + '","unexpected":true}]}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "invalid artifact entry"):
                read_manifest(path)

    def test_legacy_single_artifact_manifest_remains_readable(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy.json"
            path.write_text(
                '{"version":"1.0.0","artifact":"a.bin","sha256":"' + ("a" * 64) + '"}',
                encoding="utf-8",
            )
            manifest = read_manifest(path)
            self.assertEqual(manifest.artifacts[0].artifact, "a.bin")
            self.assertFalse(manifest.verify_signature(b"x" * 32))

    def test_artifact_paths_reject_traversal_and_cross_platform_roots(self):
        digest = "a" * 64
        for unsafe in (
            "../outside.bin",
            "packages/../outside.bin",
            "packages/./core.whl",
            "packages//core.whl",
            "/absolute/core.whl",
            "C:/absolute/core.whl",
            r"packages\\core.whl",
        ):
            with self.subTest(path=unsafe):
                with self.assertRaises(ValueError):
                    ReleaseArtifact(artifact=unsafe, sha256=digest)

    def test_artifact_lookup_requires_component_exact_suffix(self):
        manifest = ReleaseManifest(
            version="1.0.0",
            artifacts=(ReleaseArtifact(
                artifact="packages/core.whl",
                sha256=hashlib.sha256(b"release-bytes").hexdigest(),
            ),),
        )
        self.assertIsNotNone(manifest.artifact_for_path("dist/packages/core.whl"))
        self.assertIsNone(manifest.artifact_for_path("dist/other/core.whl"))
        self.assertIsNone(manifest.artifact_for_path("core.whl"))

    def test_sha_verification_rejects_symlink_when_supported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.bin"
            target.write_bytes(b"release-bytes")
            link = root / "linked.bin"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation is unavailable on this platform")
            manifest = ReleaseManifest(
                version="1.0.0",
                artifacts=(ReleaseArtifact(
                    artifact="linked.bin",
                    sha256=hashlib.sha256(b"release-bytes").hexdigest(),
                ),),
            )
            self.assertFalse(manifest.verify_sha256(link))


if __name__ == "__main__":
    unittest.main()
