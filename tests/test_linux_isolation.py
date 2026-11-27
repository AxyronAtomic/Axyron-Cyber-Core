from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.agent_runtime.linux_isolation import (
    LinuxIsolationProbe,
    require_linux_isolation,
    verify_linux_helper_artifact,
)


class LinuxIsolationProbeTests(unittest.TestCase):
    def _fixture(self, root: Path) -> Path:
        files = {
            "proc/self/ns/user": "ns",
            "proc/self/ns/mnt": "ns",
            "proc/self/ns/pid": "ns",
            "proc/self/ns/net": "ns",
            "proc/sys/kernel/seccomp/actions_avail": "kill_thread kill_process trap errno trace log allow",
            "proc/sys/user/max_user_namespaces": "1",
            "proc/self/mountinfo": "29 23 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw",
            "sys/fs/cgroup/cgroup.controllers": "cpu memory pids",
            "sys/fs/cgroup/cgroup.procs": "",
            "sys/fs/cgroup/cgroup.subtree_control": "",
        }
        for name, value in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value, encoding="utf-8")
        return root / "sys/fs/cgroup"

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
            self.assertTrue(result.cgroup_required_controllers)
            self.assertTrue(result.cgroup_delegation_writable)
            self.assertTrue(result.seccomp_interface)
            self.assertTrue(result.seccomp_required_actions)
            self.assertIsNone(result.backend_evidence)
            self.assertFalse(result.ready)

    def test_missing_interfaces_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            result = LinuxIsolationProbe(directory).inspect(is_linux=True)
            self.assertFalse(result.ready)
            self.assertGreaterEqual(len(result.blockers), 10)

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

    def test_missing_required_cgroup_controller_is_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._fixture(root)
            (root / "sys/fs/cgroup/cgroup.controllers").write_text("cpu pids")
            result = LinuxIsolationProbe(root).inspect(is_linux=True)
            self.assertFalse(result.cgroup_required_controllers)
            self.assertIn(
                "required cgroup v2 controllers (cpu, memory, pids) unavailable",
                result.blockers,
            )

    def test_missing_seccomp_kill_action_is_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._fixture(root)
            (root / "proc/sys/kernel/seccomp/actions_avail").write_text("errno trap")
            result = LinuxIsolationProbe(root).inspect(is_linux=True)
            self.assertFalse(result.seccomp_required_actions)

    def test_read_only_delegated_cgroup_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cgroup = self._fixture(root)
            cgroup.chmod(0o555)
            result = LinuxIsolationProbe(root).inspect(is_linux=True)
            self.assertFalse(result.cgroup_delegation_writable)

    def test_fake_cgroup_files_without_mountinfo_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._fixture(root)
            (root / "proc/self/mountinfo").unlink()
            result = LinuxIsolationProbe(root).inspect(is_linux=True)
            self.assertFalse(result.cgroup_v2_interface)

    def test_cgroup_path_traversal_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "without traversal"):
                LinuxIsolationProbe(directory, cgroup_path="/sys/fs/cgroup/../../tmp")

    def test_symlinked_cgroup_path_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "real-cgroup"
            target.mkdir()
            (target / "cgroup.procs").write_text("")
            (target / "cgroup.subtree_control").write_text("")
            (root / "sys").symlink_to(target, target_is_directory=True)
            result = LinuxIsolationProbe(root).inspect(is_linux=True)
            self.assertFalse(result.cgroup_delegation_writable)


    def test_helper_artifact_accepts_pinned_trusted_file(self):
        import hashlib
        import os

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "axyron-isolation-helper"
            payload = b"reviewed helper fixture"
            path.write_bytes(payload)
            path.chmod(0o500)
            result = verify_linux_helper_artifact(
                path, expected_sha256=hashlib.sha256(payload).hexdigest(),
                expected_uid=os.getuid()
            )
            self.assertEqual(result.sha256, hashlib.sha256(payload).hexdigest())
            self.assertEqual(result.owner_uid, os.getuid())
            self.assertEqual(result.size, len(payload))

    def test_helper_artifact_rejects_digest_mismatch(self):
        import os

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "helper"
            path.write_bytes(b"not trusted")
            path.chmod(0o500)
            with self.assertRaisesRegex(PermissionError, "SHA-256"):
                verify_linux_helper_artifact(
                    path, expected_sha256="0" * 64, expected_uid=os.getuid()
                )

    def test_helper_artifact_rejects_writable_file(self):
        import hashlib
        import os

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "helper"
            payload = b"helper"
            path.write_bytes(payload)
            path.chmod(0o722)
            with self.assertRaisesRegex(PermissionError, "writable|group/other|ownership, mode, type or link checks"):
                verify_linux_helper_artifact(
                    path, expected_sha256=hashlib.sha256(payload).hexdigest(),
                    expected_uid=os.getuid()
                )

    def test_helper_artifact_rejects_wrong_owner(self):
        import hashlib

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "helper"
            payload = b"helper"
            path.write_bytes(payload)
            path.chmod(0o500)
            with self.assertRaisesRegex(PermissionError, "owner"):
                verify_linux_helper_artifact(
                    path, expected_sha256=hashlib.sha256(payload).hexdigest(),
                    expected_uid=path.stat().st_uid + 1
                )

    def test_helper_artifact_rejects_symlink(self):
        import hashlib
        import os

        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target"
            link = Path(directory) / "helper"
            payload = b"helper"
            target.write_bytes(payload)
            target.chmod(0o500)
            link.symlink_to(target)
            with self.assertRaises(PermissionError):
                verify_linux_helper_artifact(
                    link, expected_sha256=hashlib.sha256(payload).hexdigest(),
                    expected_uid=os.getuid()
                )

    def test_helper_artifact_rejects_invalid_digest(self):
        import os

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "helper"
            path.write_bytes(b"helper")
            path.chmod(0o500)
            with self.assertRaisesRegex(ValueError, "lowercase 64-character"):
                verify_linux_helper_artifact(
                    path, expected_sha256="not-a-digest", expected_uid=os.getuid()
                )



if __name__ == "__main__":
    unittest.main()
