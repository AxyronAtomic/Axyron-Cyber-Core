import unittest
from pathlib import Path

class NativeIsolationLayoutTests(unittest.TestCase):
    def test_linux_launcher_source_has_required_isolation_primitives(self):
        source = Path("native/linux/axyron_namespace_launcher.c").read_text(encoding="utf-8")
        for token in (
            "CLONE_NEWUSER", "CLONE_NEWNS", "CLONE_NEWNET", "CLONE_NEWPID", "CLONE_NEWCGROUP",
            "SYS_pivot_root", "MS_REC | MS_PRIVATE", "MS_RDONLY",
            'mount("proc"', 'mount("tmpfs", "/dev"',
            'mount("tmpfs", "/tmp"', 'mount("tmpfs", "/run"',
            'mount("tmpfs", "/work"', "PR_SET_NO_NEW_PRIVS", "capset(", "PR_CAP_AMBIENT", "SYS_capset", "SYS_landlock_create_ruleset", "LANDLOCK_CREATE_RULESET_VERSION", "LANDLOCK_ABI_REQUIRED",
        ):
            self.assertIn(token, source)

    def test_launcher_is_not_setuid_helper(self):
        source = Path("native/linux/axyron_namespace_launcher.c").read_text(encoding="utf-8")
        self.assertNotIn("setuid(", source)
        self.assertNotIn("setgid(", source)

if __name__ == "__main__":
    unittest.main()
