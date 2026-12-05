from __future__ import annotations

import base64
import hashlib
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.service.update import ReleaseArtifact, ReleaseManifest, write_manifest
from scripts.release.build_update_feed import build_feed_document
from core.service.updater import (
    UpdateClient,
    UpdateError,
    _canonical_feed,
    _version_is_newer,
)


class SignedUpdaterTests(unittest.TestCase):
    HOST = "updates.example.test"
    CHANNEL_URL = "https://updates.example.test/stable/linux-x86_64.json"

    def _build_channel(self, *, version="1.2.0", artifact=b"new-release", platform="linux-x86_64"):
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes_raw()
        digest = hashlib.sha256(artifact).hexdigest()
        unsigned_manifest = ReleaseManifest(
            version=version,
            artifacts=(ReleaseArtifact(artifact="packages/axyron-core.whl", sha256=digest),),
        )
        manifest_signature = base64.b64encode(key.sign(unsigned_manifest.signing_payload())).decode("ascii")
        manifest = ReleaseManifest(
            version=version,
            artifacts=unsigned_manifest.artifacts,
            signature=manifest_signature,
        )
        manifest_document = json.dumps({
            "version": manifest.version,
            "signature": manifest.signature,
            "artifacts": [
                {"artifact": item.artifact, "sha256": item.sha256}
                for item in manifest.artifacts
            ],
        }).encode()
        now = datetime.now(timezone.utc)
        payload = {
            "schema": "axyron-core-update-feed-v1",
            "channel": "stable",
            "platform": platform,
            "version": version,
            "published_at": (now - timedelta(minutes=1)).isoformat(),
            "expires_at": (now + timedelta(days=2)).isoformat(),
            "manifest_url": "https://updates.example.test/releases/1.2.0/manifest.json",
            "artifact_url": "https://updates.example.test/releases/1.2.0/packages/axyron-core.whl",
            "artifact_path": "packages/axyron-core.whl",
            "artifact_sha256": digest,
            "artifact_size": len(artifact),
        }
        signature = base64.b64encode(key.sign(_canonical_feed(payload))).decode("ascii")
        feed = json.dumps({**payload, "signature": signature}).encode()
        return public, feed, manifest_document, artifact

    def _client(self, public, feed, manifest, artifact):
        responses = {
            self.CHANNEL_URL: feed,
            "https://updates.example.test/releases/1.2.0/manifest.json": manifest,
            "https://updates.example.test/releases/1.2.0/packages/axyron-core.whl": artifact,
        }

        def fetcher(url, limit, timeout):
            data = responses[url]
            if len(data) > limit:
                raise AssertionError("test response unexpectedly exceeds limit")
            return data

        return UpdateClient(
            channel_url=self.CHANNEL_URL,
            trusted_public_key=public,
            allowed_hosts={self.HOST},
            channel="stable",
            platform="linux-x86_64",
            fetcher=fetcher,
        )

    def test_discovers_and_stages_new_signed_release(self):
        public, feed, manifest, artifact = self._build_channel()
        client = self._client(public, feed, manifest, artifact)
        candidate = client.check_for_update("1.1.0")
        self.assertIsNotNone(candidate)
        with candidate:
            self.assertEqual(candidate.version, "1.2.0")
            self.assertEqual(candidate.artifact_path.read_bytes(), artifact)
            self.assertTrue(candidate.manifest_path.is_file())

    def test_rejects_tampered_artifact(self):
        public, feed, manifest, artifact = self._build_channel()
        client = self._client(public, feed, manifest, b"tampered")
        with self.assertRaisesRegex(UpdateError, "size|hash"):
            client.check_for_update("1.1.0")

    def test_rejects_invalid_feed_signature(self):
        public, feed, manifest, artifact = self._build_channel()
        raw = json.loads(feed)
        raw["version"] = "9.9.9"
        client = self._client(public, json.dumps(raw).encode(), manifest, artifact)
        with self.assertRaisesRegex(UpdateError, "signature"):
            client.check_for_update("1.1.0")

    def test_rejects_wrong_platform(self):
        public, feed, manifest, artifact = self._build_channel(platform="windows-x86_64")
        client = self._client(public, feed, manifest, artifact)
        with self.assertRaisesRegex(UpdateError, "channel/platform"):
            client.check_for_update("1.1.0")

    def test_rejects_untrusted_hosts(self):
        public, feed, manifest, artifact = self._build_channel()
        raw = json.loads(feed)
        raw["artifact_url"] = "https://evil.example.test/payload"
        unsigned = {key: value for key, value in raw.items() if key != "signature"}
        key = Ed25519PrivateKey.generate()
        # Even a valid signature cannot authorize a host outside the allowlist.
        raw["signature"] = base64.b64encode(key.sign(_canonical_feed(unsigned))).decode()
        wrong_public = key.public_key().public_bytes_raw()
        client = self._client(wrong_public, json.dumps(raw).encode(), manifest, artifact)
        with self.assertRaisesRegex(UpdateError, "trusted host"):
            client.check_for_update("1.1.0")

    def test_does_not_offer_same_or_older_version(self):
        public, feed, manifest, artifact = self._build_channel(version="1.2.0")
        client = self._client(public, feed, manifest, artifact)
        self.assertIsNone(client.check_for_update("1.2.0"))
        self.assertIsNone(client.check_for_update("1.3.0"))

    def test_semver_prerelease_ordering(self):
        self.assertTrue(_version_is_newer("1.0.0", "1.0.0-rc.1"))
        self.assertTrue(_version_is_newer("1.0.0-rc.2", "1.0.0-rc.1"))
        self.assertFalse(_version_is_newer("1.0.0-alpha", "1.0.0"))
        self.assertFalse(_version_is_newer("1.0.0-rc.1", "1.0.0-rc.2"))

    def test_publisher_builds_feed_only_from_matching_signed_manifest(self):
        public, feed, manifest_document, artifact = self._build_channel()
        del feed
        key = Ed25519PrivateKey.generate()
        payload_digest = hashlib.sha256(artifact).hexdigest()
        unsigned_manifest = ReleaseManifest(
            version="1.2.0",
            artifacts=(ReleaseArtifact(
                artifact="packages/axyron-core.whl",
                sha256=payload_digest,
            ),),
        )
        signature = base64.b64encode(key.sign(unsigned_manifest.signing_payload())).decode("ascii")
        signed_manifest = ReleaseManifest(
            version=unsigned_manifest.version,
            artifacts=unsigned_manifest.artifacts,
            signature=signature,
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            private_path = root / "publisher.pem"
            private_path.write_bytes(key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ))
            private_path.chmod(0o600)
            artifact_path = root / "packages" / "axyron-core.whl"
            artifact_path.parent.mkdir()
            artifact_path.write_bytes(artifact)
            manifest_path = write_manifest(root / "manifest.json", signed_manifest)
            output = build_feed_document(
                manifest_path=manifest_path,
                artifact_path=artifact_path,
                private_key_path=private_path,
                channel="stable",
                platform="linux-x86_64",
                manifest_url="https://updates.example.test/releases/1.2.0/manifest.json",
                artifact_url="https://updates.example.test/releases/1.2.0/packages/axyron-core.whl",
                output_path=root / "channel.json",
            )
            self.assertTrue(output.is_file())
            parsed = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(parsed["version"], "1.2.0")
            self.assertEqual(parsed["artifact_sha256"], payload_digest)
            self.assertEqual(parsed["artifact_size"], len(artifact))
            from core.service.updater import UpdateFeed
            UpdateFeed.parse(
                output.read_bytes(),
                trusted_public_key=key.public_key().public_bytes_raw(),
                allowed_hosts=frozenset({self.HOST}),
                expected_channel="stable",
                expected_platform="linux-x86_64",
            )

    def test_publisher_refuses_group_or_world_readable_private_key(self):
        key = Ed25519PrivateKey.generate()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            private_path = root / "publisher.pem"
            private_path.write_bytes(key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ))
            private_path.chmod(0o644)
            artifact = b"payload"
            manifest = ReleaseManifest(
                version="1.2.0",
                artifacts=(ReleaseArtifact(
                    artifact="packages/core.whl",
                    sha256=hashlib.sha256(artifact).hexdigest(),
                ),),
            )
            signature = base64.b64encode(key.sign(manifest.signing_payload())).decode("ascii")
            signed = ReleaseManifest(
                version=manifest.version, artifacts=manifest.artifacts, signature=signature,
            )
            manifest_path = write_manifest(root / "manifest.json", signed)
            artifact_path = root / "core.whl"
            artifact_path.write_bytes(artifact)
            with self.assertRaisesRegex(ValueError, "owner-only"):
                build_feed_document(
                    manifest_path=manifest_path,
                    artifact_path=artifact_path,
                    private_key_path=private_path,
                    channel="stable",
                    platform="linux-x86_64",
                    manifest_url="https://updates.example.test/manifest.json",
                    artifact_url="https://updates.example.test/core.whl",
                    output_path=root / "channel.json",
                )

    def test_downgrade_rejection_also_cleans_staged_candidate(self):
        public, feed, manifest, artifact = self._build_channel()
        client = self._client(public, feed, manifest, artifact)
        candidate = client.check_for_update("1.1.0")
        with patch("core.service.updater._installed_version", return_value="1.3.0"):
            with self.assertRaisesRegex(UpdateError, "downgrade refused"):
                client.apply_update(
                    candidate,
                    root="/tmp/axyron-test",
                    restart_service=lambda: None,
                    health_check=lambda: True,
                )
        self.assertTrue(candidate._consumed)

    def test_apply_requires_valid_candidate_and_uses_health_checked_lifecycle(self):
        public, feed, manifest, artifact = self._build_channel()
        client = self._client(public, feed, manifest, artifact)
        candidate = client.check_for_update("1.1.0")
        with (
            patch("core.service.updater._installed_version", return_value="1.1.0"),
            patch("core.service.updater.upgrade_release_with_health_check", return_value="activated") as apply,
        ):
            result = client.apply_update(
                candidate,
                root="/tmp/axyron-test",
                restart_service=lambda: None,
                health_check=lambda: True,
            )
        self.assertEqual(result, "activated")
        apply.assert_called_once()
        self.assertTrue(candidate._consumed)
        with self.assertRaises(UpdateError):
            client.apply_update(
                candidate, root="/tmp/axyron-test",
                restart_service=lambda: None, health_check=lambda: True,
            )


if __name__ == "__main__":
    unittest.main()
