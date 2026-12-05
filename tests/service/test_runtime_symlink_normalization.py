import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.integrity.guardian import IntegrityManifest, verify_integrity
from scripts.release.build_integrity_manifest import build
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
                """[project]
name = "fixture"
version = "1.2.3"
""",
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
            manifest_path = base / "integrity-manifest.json"
            public_key_path = base / "integrity-public.pem"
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


if __name__ == "__main__":
    unittest.main()
