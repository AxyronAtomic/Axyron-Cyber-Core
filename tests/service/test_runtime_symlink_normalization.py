import base64
import hashlib
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.integrity.guardian import IntegrityManifest, verify_integrity
from scripts.release.build_integrity_manifest import build
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts.release.build_integrity_manifest import build as build_integrity_manifest

from scripts.release.normalize_runtime_symlinks import normalize_runtime_symlinks


class RuntimeSymlinkNormalizationTests(unittest.TestCase):
    def test_relative_file_symlink_is_materialized_as_independent_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "bin" / "python3.12"
            alias = root / "bin" / "python3"
            target.parent.mkdir()
            target.write_bytes(b"runtime executable")
            target.chmod(0o755)
            alias.symlink_to("python3.12")

            self.assertEqual(normalize_runtime_symlinks(root), 1)
            self.assertFalse(alias.is_symlink())
            self.assertEqual(alias.read_bytes(), target.read_bytes())
            self.assertEqual(alias.stat().st_mode & 0o777, 0o755)
            self.assertNotEqual(alias.stat().st_ino, target.stat().st_ino)

    def test_escaping_symlink_is_rejected_without_modification(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "runtime"
            root.mkdir()
            outside = base / "outside"
            outside.write_text("outside")
            link = root / "escape"
            link.symlink_to(Path(os.path.relpath(outside, root)))

            with self.assertRaisesRegex(ValueError, "escapes bundle"):
                normalize_runtime_symlinks(root)
            self.assertTrue(link.is_symlink())

    def test_directory_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "real-dir"
            target.mkdir()
            (target / "module.so").write_bytes(b"module")
            (root / "lib").symlink_to("real-dir", target_is_directory=True)

            with self.assertRaisesRegex(ValueError, "directory/special-file"):
                normalize_runtime_symlinks(root)
            self.assertTrue((root / "lib").is_symlink())


    def test_normalized_runtime_is_accepted_by_signed_integrity_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "install"
            runtime = root / "runtime"
            binary_dir = runtime / "bin"
            binary_dir.mkdir(parents=True)
            executable = binary_dir / "python3.12"
            alias = binary_dir / "python3"
            executable.write_bytes(b"verified embedded runtime")
            executable.chmod(0o755)
            alias.symlink_to("python3.12")
            (root / "pyproject.toml").write_text(
                '[project]\\nname = "fixture"\\nversion = "1.2.3"\\n',
                encoding="utf-8",
            )

            self.assertEqual(normalize_runtime_symlinks(runtime), 1)
            self.assertFalse(alias.is_symlink())

            signing_key = Ed25519PrivateKey.generate()
            private_pem = signing_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ).decode("ascii")
            manifest_path = base / "integrity.json"
            public_key_path = base / "integrity.pub"
            with patch.dict(os.environ, {"AXYRON_RELEASE_MANIFEST_PRIVATE_KEY": private_pem}):
                build(
                    root,
                    manifest_path,
                    public_key_path,
                    include_paths=("runtime", "pyproject.toml"),
                )

            self.assertLessEqual(manifest_path.stat().st_size, 32 * 1024 * 1024)
            manifest = IntegrityManifest.read(manifest_path)
            report = verify_integrity(
                manifest,
                installation_root=root,
                trusted_public_key=public_key_path.read_bytes(),
            )
            self.assertTrue(report.clean, report.findings)
            self.assertIn("runtime/bin/python3", {entry.path for entry in manifest.entries})
            self.assertIn("runtime/bin/python3.12", {entry.path for entry in manifest.entries})

    def test_normalized_runtime_is_accepted_by_signed_integrity_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "install"
            runtime = root / "runtime"
            binary_dir = runtime / "bin"
            binary_dir.mkdir(parents=True)
            executable = binary_dir / "python3.12"
            alias = binary_dir / "python3"
            executable.write_bytes(b"embedded python runtime fixture")
            executable.chmod(0o755)
            alias.symlink_to("python3.12")

            self.assertEqual(normalize_runtime_symlinks(runtime), 1)
            self.assertFalse(alias.is_symlink())

            key = Ed25519PrivateKey.generate()
            private_pem = key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ).decode("ascii")
            manifest_path = base / "output" / "integrity-manifest.json"
            public_key_path = base / "trust" / "integrity-public.pem"
            with patch.dict(os.environ, {"AXYRON_RELEASE_MANIFEST_PRIVATE_KEY": private_pem}):
                build_integrity_manifest(
                    root,
                    manifest_path,
                    public_key_path,
                    version_override="0.1.0-test",
                    include_paths=("runtime",),
                )

            manifest_bytes = manifest_path.read_bytes()
            self.assertLessEqual(len(manifest_bytes), 32 * 1024 * 1024)
            manifest = json.loads(manifest_bytes)
            payload = json.dumps(
                {"version": manifest["version"], "files": manifest["files"]},
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            public_key = serialization.load_pem_public_key(public_key_path.read_bytes())
            public_key.verify(base64.b64decode(manifest["signature"]), payload)
            expected = hashlib.sha256(executable.read_bytes()).hexdigest()
            entries = {item["path"]: item["sha256"] for item in manifest["files"]}
            self.assertEqual(entries["runtime/bin/python3.12"], expected)
            self.assertEqual(entries["runtime/bin/python3"], expected)

    def test_absolute_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target"
            target.write_text("target")
            link = root / "absolute"
            link.symlink_to(target)

            with self.assertRaisesRegex(ValueError, "absolute"):
                normalize_runtime_symlinks(root)
            self.assertTrue(link.is_symlink())


if __name__ == "__main__":
    unittest.main()
