from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.agent_runtime.cgroup_v2 import (
    CgroupV2Limits, CgroupV2Lease, _parse_mountinfo, _verify_cgroup2_mount,
)


class CgroupV2Tests(unittest.TestCase):
    def test_limits_are_bounded(self):
        self.assertEqual(CgroupV2Limits().pids_max, 64)
        for kwargs in ({"pids_max": True}, {"cpu_quota_us": 0},
                       {"memory_max_bytes": 1024}, {"pids_max": 5000}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                CgroupV2Limits(**kwargs)

    def test_rejects_path_traversal_and_bad_identifier(self):
        with self.assertRaises(ValueError):
            CgroupV2Lease.create("/sys/fs/cgroup/../host", "task")
        with tempfile.TemporaryDirectory() as root, self.assertRaises(ValueError):
            CgroupV2Lease.create(root, "../escape")

    def test_rejects_missing_controllers(self):
        with tempfile.TemporaryDirectory() as root:
            p = Path(root)
            (p / "cgroup.controllers").write_text("cpu pids")
            (p / "cgroup.subtree_control").write_text("cpu pids")
            with patch("core.agent_runtime.cgroup_v2._verify_cgroup2_mount"):
                with self.assertRaises(PermissionError):
                    CgroupV2Lease.create(root, "task")

    def test_requires_controllers_enabled(self):
        with tempfile.TemporaryDirectory() as root:
            p = Path(root)
            (p / "cgroup.controllers").write_text("cpu memory pids")
            (p / "cgroup.subtree_control").write_text("cpu pids")
            with patch("core.agent_runtime.cgroup_v2._verify_cgroup2_mount"):
                with self.assertRaises(PermissionError):
                    CgroupV2Lease.create(root, "task")

    def test_rejects_symlinked_path_component(self):
        with tempfile.TemporaryDirectory() as root:
            p = Path(root)
            (p / "real").mkdir()
            (p / "link").symlink_to(p / "real", target_is_directory=True)
            with self.assertRaises(OSError):
                CgroupV2Lease.create(str(p / "link"), "task")

    def test_mountinfo_only_accepts_cgroup2_and_decodes_mountpoint(self):
        data = (
            "31 20 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"
            "32 20 0:28 / /run/user/1000/cg\\040delegated rw - cgroup2 cgroup rw\n"
            "33 20 0:29 / /sys/fs/other rw - tmpfs tmpfs rw\n"
        )
        self.assertEqual(
            _parse_mountinfo(data),
            [("/", "/sys/fs/cgroup"), ("/", "/run/user/1000/cg delegated")],
        )

    def test_mount_verification_rejects_non_cgroup2_filesystem(self):
        with tempfile.TemporaryDirectory() as root:
            fd = __import__("os").open(root, __import__("os").O_RDONLY)
            try:
                with patch("core.agent_runtime.cgroup_v2._statfs_type", return_value=0x01021994):
                    with self.assertRaises(PermissionError):
                        _verify_cgroup2_mount(fd, root)
            finally:
                __import__("os").close(fd)

    def test_mount_verification_requires_matching_mountpoint(self):
        with tempfile.TemporaryDirectory() as root:
            fd = __import__("os").open(root, __import__("os").O_RDONLY)
            try:
                with patch("core.agent_runtime.cgroup_v2._statfs_type", return_value=0x63677270), \
                     patch("builtins.open", unittest.mock.mock_open(read_data=
                         "31 20 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup rw\\n")):
                    with self.assertRaises(PermissionError):
                        _verify_cgroup2_mount(fd, root)
            finally:
                __import__("os").close(fd)


if __name__ == "__main__":
    unittest.main()
