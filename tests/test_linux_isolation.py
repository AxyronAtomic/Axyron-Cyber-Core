from __future__ import annotations
import tempfile
import unittest
from pathlib import Path
from core.agent_runtime.linux_isolation import LinuxIsolationProbe, require_linux_isolation


class LinuxIsolationProbeTests(unittest.TestCase):
    def _fixture(self, root: Path) -> None:
        files = {
            "proc/self/ns/user": "ns", "proc/self/ns/mnt": "ns",
            "proc/self/ns/pid": "ns", "proc/self/ns/net": "ns",
            "proc/sys/kernel/seccomp/actions_avail": "kill_thread kill_process",
            "proc/sys/user/max_user_namespaces": "1",
            "sys/fs/cgroup/cgroup.controllers": "cpu memory pids",
        }
        for name, value in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value, encoding="utf-8")

    def test_interfaces_do_not_imply_enforcement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._fixture(root)
            result = LinuxIsolationProbe(root).inspect(is_linux=True)
            self.assertTrue(result.user_namespace_interface)
            self.assertTrue(result.mount_namespace_interface)
            self.assertTrue(result.pid_namespace_interface)
            self.assertTrue(result.network_namespace_interface)
            self.assertTrue(result.cgroup_v2_interface)
            self.assertEqual(result.cgroup_controllers, ("cpu", "memory", "pids"))
            self.assertTrue(result.seccomp_interface)
            self.assertFalse(result.backend_enforced)
            self.assertFalse(result.ready)

    def test_missing_interfaces_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            result = LinuxIsolationProbe(directory).inspect(is_linux=True)
            self.assertFalse(result.ready)
            self.assertGreaterEqual(len(result.blockers), 7)

    def test_non_linux_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            result = LinuxIsolationProbe(directory).inspect(is_linux=False)
            self.assertFalse(result.is_linux)
            with self.assertRaisesRegex(RuntimeError, "Linux is required"):
                require_linux_isolation(result)

    def test_disabled_unprivileged_user_namespaces_are_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._fixture(root)
            setting = root / "proc/sys/kernel/unprivileged_userns_clone"
            setting.parent.mkdir(parents=True, exist_ok=True)
            setting.write_text("0", encoding="utf-8")
            self.assertFalse(
                LinuxIsolationProbe(root).inspect(is_linux=True).user_namespace_interface
            )


if __name__ == "__main__":
    unittest.main()
