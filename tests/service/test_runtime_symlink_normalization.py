import os
import tempfile
import unittest
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
