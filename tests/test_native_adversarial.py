import re
import unittest
from pathlib import Path


LAUNCHER = Path("native/linux/axyron_namespace_launcher.c")
MAKEFILE = Path("Makefile")


class NativeIsolationAdversarialLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = LAUNCHER.read_text(encoding="utf-8")
        cls.makefile = MAKEFILE.read_text(encoding="utf-8")

    def test_launcher_has_no_privileged_helper_entrypoints(self):
        self.assertNotIn("setuid(", self.source)
        self.assertNotIn("setgid(", self.source)
        self.assertNotIn("cap_setuid", self.source)
        self.assertNotIn("install_workload_capabilities", self.source)

    def test_workload_identity_is_non_root(self):
        self.assertRegex(
            self.source,
            r"uid\s*==\s*0\s*\|\|\s*gid\s*==\s*0",
        )
        self.assertIn("setresgid(0, 0, 0)", self.source)
        self.assertIn("setresuid(0, 0, 0)", self.source)

    def test_rootfs_is_restricted_before_bind_mount(self):
        self.assertIn("fstat(rootfs_fd, &root_meta)", self.source)
        self.assertIn("S_ISDIR(root_meta.st_mode)", self.source)
        self.assertIn("root_meta.st_uid != 0", self.source)
        self.assertIn("(root_meta.st_mode & 0022) != 0", self.source)
        self.assertIn("MS_BIND | MS_REC", self.source)
        self.assertIn("MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV", self.source)

    def test_host_root_is_detached_after_pivot(self):
        self.assertIn("SYS_pivot_root", self.source)
        self.assertIn('umount2("/.oldroot", MNT_DETACH)', self.source)
        self.assertIn('rmdir("/.oldroot")', self.source)
        self.assertNotIn('mount("/", "/tmp/axyron-root"', self.source)

    def test_writable_mounts_are_explicit_and_hardened(self):
        expected = (
            'mount("tmpfs", "/dev"',
            'mount("tmpfs", "/tmp"',
            'mount("tmpfs", "/run"',
            'mount("tmpfs", "/work"',
        )
        for token in expected:
            self.assertIn(token, self.source)

        writable_flags = "MS_NOSUID | MS_NODEV | MS_NOEXEC"
        self.assertGreaterEqual(self.source.count(writable_flags), 4)

        self.assertNotIn('mount("tmpfs", "/",', self.source)
        self.assertNotIn('mount("tmpfs", "/home"', self.source)

    def test_landlock_fails_closed_and_limits_writable_paths(self):
        self.assertIn("LANDLOCK_CREATE_RULESET_VERSION", self.source)
        self.assertIn("LANDLOCK_ABI_REQUIRED = 5", self.source)
        self.assertIn("if (abi < LANDLOCK_ABI_REQUIRED)", self.source)
        self.assertIn('const char *writable[] = {"/tmp", "/run", "/work"}', self.source)

        writable_match = re.search(
            r'const char \*writable\[\] = \{([^}]*)\};',
            self.source,
        )
        self.assertIsNotNone(writable_match)
        self.assertEqual(
            writable_match.group(1).replace('"', "").replace(" ", "").split(","),
            ["/tmp", "/run", "/work"],
        )

    def test_seccomp_checks_architecture_and_no_new_privs(self):
        self.assertIn("AUDIT_ARCH_X86_64", self.source)
        self.assertIn("AUDIT_ARCH_AARCH64", self.source)
        self.assertIn("SECCOMP_RET_KILL_PROCESS", self.source)
        self.assertIn("PR_SET_NO_NEW_PRIVS", self.source)
        self.assertIn("PR_SET_SECCOMP", self.source)

    def test_namespace_and_capability_reduction_are_present(self):
        for token in (
            "CLONE_NEWUSER",
            "CLONE_NEWNS",
            "CLONE_NEWNET",
            "CLONE_NEWPID",
            "CLONE_NEWCGROUP",
            "MS_REC | MS_PRIVATE",
            "SYS_capset",
            "PR_CAP_AMBIENT_CLEAR_ALL",
            "close_range",
        ):
            self.assertIn(token, self.source)

    def test_absolute_executable_is_required_before_exec(self):
        self.assertIn("command[0][0] != '/'", self.source)
        self.assertIn("execv(command[0], command)", self.source)

    def test_fd_closure_happens_before_exec(self):
        close_pos = self.source.index("close_inherited_fds()")
        exec_pos = self.source.index("execv(command[0], command)")
        self.assertLess(close_pos, exec_pos)

    def test_makefile_exposes_native_test_target_as_phony(self):
        self.assertRegex(self.makefile, r"\.PHONY:.*\bnative-linux-test\b")
        self.assertIn("native-linux-test: native-linux", self.makefile)


if __name__ == "__main__":
    unittest.main()
