import os
import tempfile
import unittest
from pathlib import Path

from core.agent_runtime.trusted_rootfs import (
    TrustedRootfsError,
    fingerprint_trusted_rootfs,
    validate_trusted_rootfs,
)


class TrustedRootfsTests(unittest.TestCase):
    def test_private_supervisor_owned_tree_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "rootfs"
            root.mkdir(mode=0o755)
            (root / "bin").mkdir(mode=0o755)
            tool = root / "bin" / "tool"
            tool.write_bytes(b"trusted")
            tool.chmod(0o755)
            self.assertEqual(validate_trusted_rootfs(root, supervisor_uid=os.geteuid()), root.resolve())

    def test_group_writable_entry_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "rootfs"
            root.mkdir(mode=0o755)
            bad = root / "bad"
            bad.write_bytes(b"x")
            bad.chmod(0o664)
            with self.assertRaises(TrustedRootfsError):
                validate_trusted_rootfs(root, supervisor_uid=os.geteuid())

    def test_symlink_must_resolve_inside_rootfs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "rootfs"
            root.mkdir(mode=0o755)
            outside = Path(directory) / "outside"
            outside.write_bytes(b"secret")
            (root / "escape").symlink_to(outside)
            with self.assertRaises(TrustedRootfsError):
                validate_trusted_rootfs(root, supervisor_uid=os.geteuid())

    def test_special_files_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "rootfs"
            root.mkdir(mode=0o755)
            fifo = root / "fifo"
            os.mkfifo(fifo)
            with self.assertRaises(TrustedRootfsError):
                validate_trusted_rootfs(root, supervisor_uid=os.geteuid())

    def test_fingerprint_changes_when_file_content_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "rootfs"
            root.mkdir(mode=0o755)
            tool = root / "tool"
            tool.write_bytes(b"one")
            first = fingerprint_trusted_rootfs(root, supervisor_uid=os.geteuid())
            tool.write_bytes(b"two")
            second = fingerprint_trusted_rootfs(root, supervisor_uid=os.geteuid())
            self.assertNotEqual(first, second)
            self.assertEqual(len(first), 64)
            self.assertEqual(len(second), 64)

if __name__ == "__main__":
    unittest.main()
