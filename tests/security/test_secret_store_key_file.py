from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from core.secrets.store import EncryptedFileSecretStore


class SecretMasterKeyFileSecurityTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW"),
                         "O_NOFOLLOW is required for this POSIX symlink test")
    def test_master_key_refuses_leaf_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "attacker-controlled"
            target.write_bytes(b"")
            key_path = root / "master.key"
            key_path.symlink_to(target)
            with self.assertRaises(OSError):
                EncryptedFileSecretStore(root / "secrets.sqlite3", key_path=key_path)
            self.assertEqual(target.read_bytes(), b"")

    @unittest.skipUnless(os.name == "posix", "POSIX hard-link semantics required")
    def test_master_key_refuses_hard_linked_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = root / "original.key"
            original.write_bytes(b"")
            linked = root / "master.key"
            os.link(original, linked)
            with self.assertRaisesRegex(PermissionError, "hard-linked"):
                EncryptedFileSecretStore(root / "secrets.sqlite3", key_path=linked)
            self.assertEqual(original.read_bytes(), b"")

    def test_master_key_refuses_oversized_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key_path = root / "master.key"
            key_path.write_bytes(b"x" * 129)
            with self.assertRaisesRegex(ValueError, "oversized"):
                EncryptedFileSecretStore(root / "secrets.sqlite3", key_path=key_path)


if __name__ == "__main__":
    unittest.main()
