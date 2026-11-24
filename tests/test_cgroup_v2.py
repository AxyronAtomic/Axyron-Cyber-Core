from __future__ import annotations
import tempfile
import unittest
from pathlib import Path
from core.agent_runtime.cgroup_v2 import CgroupV2Limits, CgroupV2Lease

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
            p=Path(root); (p/"cgroup.controllers").write_text("cpu pids")
            (p/"cgroup.subtree_control").write_text("cpu pids")
            with self.assertRaises(PermissionError):
                CgroupV2Lease.create(root, "task")
    def test_requires_controllers_enabled(self):
        with tempfile.TemporaryDirectory() as root:
            p=Path(root); (p/"cgroup.controllers").write_text("cpu memory pids")
            (p/"cgroup.subtree_control").write_text("cpu pids")
            with self.assertRaises(PermissionError):
                CgroupV2Lease.create(root, "task")
    def test_rejects_symlinked_path_component(self):
        with tempfile.TemporaryDirectory() as root:
            p=Path(root); (p/"real").mkdir()
            (p/"link").symlink_to(p/"real", target_is_directory=True)
            with self.assertRaises(OSError):
                CgroupV2Lease.create(str(p/"link"), "task")

if __name__ == "__main__": unittest.main()
