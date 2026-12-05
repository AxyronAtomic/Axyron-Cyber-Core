from __future__ import annotations

import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.integrity.guardian import IntegrityEntry, IntegrityManifest
from core.protection.assessment import ARPSAssessor
from core.protection.state_machine import ARPSClassification


class _LicenseGuard:
    def __init__(self, status="active", *, error=False):
        self.status = status
        self.error = error

    def verify(self):
        if self.error:
            raise RuntimeError("license state unavailable")
        return SimpleNamespace(status=self.status)


class ARPSAssessorTests(unittest.TestCase):
    def _fixture(self, directory: Path, *, content: bytes = b"trusted"):
        root = directory / "site-packages"
        root.mkdir()
        component = root / "core.bin"
        component.write_bytes(content)
        private_key = Ed25519PrivateKey.generate()
        entry = IntegrityEntry(
            path="core.bin",
            sha256=hashlib.sha256(content).hexdigest(),
        )
        unsigned = IntegrityManifest(version="1.0.0", entries=(entry,), signature="pending")
        signature = base64.b64encode(private_key.sign(unsigned.signing_payload())).decode("ascii")
        manifest = {
            "version": "1.0.0",
            "files": [{"path": entry.path, "sha256": entry.sha256}],
            "signature": signature,
        }
        manifest_path = directory / "integrity-manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        public_key_path = directory / "integrity-public.pem"
        public_key_path.write_bytes(private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ))
        return root, component, manifest_path, public_key_path

    def _assessor(self, root, manifest, public_key, license_guard):
        return ARPSAssessor(
            manifest_path=manifest,
            installation_root=root,
            integrity_public_key_path=public_key,
            license_guard=license_guard,
        )

    def test_clean_integrity_and_active_lease_are_accepted_without_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            root, component, manifest, public_key = self._fixture(Path(directory))
            before = component.read_bytes()
            result = self._assessor(root, manifest, public_key, _LicenseGuard()).assess()
            self.assertEqual(result.classification, ARPSClassification.CLEAN)
            self.assertEqual(result.reason_code, "integrity_and_license_valid")
            self.assertEqual(component.read_bytes(), before)

    def test_valid_offline_grace_is_allowed_only_after_integrity_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, manifest, public_key = self._fixture(Path(directory))
            result = self._assessor(root, manifest, public_key, _LicenseGuard("offline_grace")).assess()
            self.assertEqual(result.classification, ARPSClassification.OFFLINE_ALLOWED)

    def test_signed_critical_file_mismatch_confirms_tamper_before_license_check(self):
        with tempfile.TemporaryDirectory() as directory:
            root, component, manifest, public_key = self._fixture(Path(directory))
            component.write_bytes(b"modified")
            result = self._assessor(root, manifest, public_key, _LicenseGuard(error=True)).assess()
            self.assertEqual(result.classification, ARPSClassification.TAMPER_CONFIRMED)
            self.assertEqual(result.integrity_findings, ("HASH_MISMATCH",))

    def test_invalid_manifest_signature_requires_trust_review_not_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, manifest, public_key = self._fixture(Path(directory))
            other_key = Ed25519PrivateKey.generate().public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            public_key.write_bytes(other_key)
            result = self._assessor(root, manifest, public_key, _LicenseGuard()).assess()
            self.assertEqual(result.classification, ARPSClassification.TRUST_REVIEW)
            self.assertEqual(result.integrity_findings, ("SIGNATURE_INVALID",))

    def test_missing_trust_anchor_requires_review_not_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, manifest, public_key = self._fixture(Path(directory))
            public_key.unlink()
            result = self._assessor(root, manifest, public_key, _LicenseGuard()).assess()
            self.assertEqual(result.classification, ARPSClassification.TRUST_REVIEW)
            self.assertEqual(result.reason_code, "integrity_trust_anchor_unavailable")

    def test_license_failure_is_review_and_never_tamper(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, manifest, public_key = self._fixture(Path(directory))
            result = self._assessor(root, manifest, public_key, _LicenseGuard(error=True)).assess()
            self.assertEqual(result.classification, ARPSClassification.LICENSE_REVIEW)
            self.assertEqual(result.reason_code, "license_lease_unverifiable")

    def test_missing_license_guard_does_not_allow_protected_operations(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, manifest, public_key = self._fixture(Path(directory))
            result = self._assessor(root, manifest, public_key, None).assess()
            self.assertEqual(result.classification, ARPSClassification.LICENSE_REVIEW)

    def test_unrecognized_integrity_finding_requires_operational_review(self):
        with tempfile.TemporaryDirectory() as directory:
            root, component, manifest, public_key = self._fixture(Path(directory))
            component.unlink()
            component.mkdir()
            result = self._assessor(root, manifest, public_key, _LicenseGuard()).assess()
            self.assertEqual(result.classification, ARPSClassification.OPERATIONAL_REVIEW)


if __name__ == "__main__":
    unittest.main()
