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


    def test_read_usage_returns_kernel_resource_counters(self):
        lease = CgroupV2Lease(10, 11, "job")
        values = {
            "cpu.stat": "usage_usec 12345\nuser_usec 8000\nsystem_usec 4345",
            "memory.current": "4096",
            "memory.peak": "8192",
            "pids.current": "3",
            "pids.peak": "7",
        }
        with patch("core.agent_runtime.cgroup_v2._read", side_effect=lambda fd, name: values[name]):
            usage = lease.read_usage()
        self.assertEqual(usage.cpu_usage_usec, 12345)
        self.assertEqual(usage.memory_current_bytes, 4096)
        self.assertEqual(usage.memory_peak_bytes, 8192)
        self.assertEqual(usage.pids_current, 3)
        self.assertEqual(usage.pids_peak, 7)

    def test_read_usage_rejects_malformed_or_duplicate_cpu_counters(self):
        lease = CgroupV2Lease(10, 11, "job")
        for cpu_stat in (
            "usage_usec nope",
            "usage_usec 1\\nusage_usec 2",
            "usage_usec 1\\nmalformed",
            "usage_usec -1",
        ):
            with self.subTest(cpu_stat=cpu_stat):
                values = {
                    "cpu.stat": cpu_stat,
                    "memory.current": "1024",
                    "pids.current": "1",
                }
                with patch("core.agent_runtime.cgroup_v2._read",
                           side_effect=lambda fd, name: values[name]):
                    with self.assertRaises(PermissionError):
                        lease.read_usage()

    def test_read_usage_fails_closed_when_required_counters_are_missing(self):
        lease = CgroupV2Lease(10, 11, "job")
        values = {"cpu.stat": "usage_usec 12", "memory.current": "1024"}
        def read_counter(fd, name):
            if name not in values:
                raise FileNotFoundError(name)
            return values[name]
        with patch("core.agent_runtime.cgroup_v2._read", side_effect=read_counter):
            with self.assertRaises(PermissionError):
                lease.read_usage()

    def test_terminate_and_wait_empty_uses_recursive_kernel_kill(self):
        lease = CgroupV2Lease(10, 11, "job")
        with patch("core.agent_runtime.cgroup_v2._write") as write, \
             patch("core.agent_runtime.cgroup_v2._read",
                   side_effect=["populated 1\nfrozen 0", "populated 0\nfrozen 0"]), \
             patch("core.agent_runtime.cgroup_v2.time.sleep"):
            lease.terminate_and_wait_empty()
        write.assert_called_once_with(11, "cgroup.kill", "1")

    def test_terminate_and_wait_empty_rejects_malformed_kernel_state(self):
        lease = CgroupV2Lease(10, 11, "job")
        with patch("core.agent_runtime.cgroup_v2._write"), \
             patch("core.agent_runtime.cgroup_v2._read", return_value="frozen 0"):
            with self.assertRaises(PermissionError):
                lease.terminate_and_wait_empty(timeout_seconds=0.1)

    def test_terminate_and_wait_empty_rejects_invalid_timeout(self):
        lease = CgroupV2Lease(10, 11, "job")
        for value in (True, 0, float("nan"), float("inf")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                lease.terminate_and_wait_empty(timeout_seconds=value)


if __name__ == "__main__":
    unittest.main()
