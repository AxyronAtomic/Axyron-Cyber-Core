from __future__ import annotations

from pathlib import Path
import re
import unittest


class NamespaceLauncherContractTests(unittest.TestCase):
    def _source(self) -> str:
        return (Path(__file__).parents[1] / "native/linux/axyron_namespace_launcher.c").read_text(
            encoding="utf-8"
        )

    def test_launcher_requires_complete_argument_contract(self):
        source = self._source()
        self.assertIn("if (argc < 13 ||", source)
        self.assertIn('strcmp(argv[1], "--rootfs-fd")', source)
        self.assertIn('strcmp(argv[3], "--uid")', source)
        self.assertIn('strcmp(argv[5], "--gid")', source)
        self.assertIn('strcmp(argv[7], "--network")', source)
        self.assertIn('strcmp(argv[8], "deny-all")', source)
        self.assertIn('strcmp(argv[9], "--attest-fd")', source)
        self.assertIn('strcmp(argv[11], "--")', source)
        self.assertIn("attest_fd", source)
        self.assertIn("&argv[12]", source)

    def test_seccomp_architecture_gate_allows_supported_architectures(self):
        source = self._source()
        self.assertIn(
            "AUDIT_ARCH_X86_64, 1, 0",
            source,
        )
        self.assertIn(
            "AUDIT_ARCH_AARCH64, 0, 1",
            source,
        )
        self.assertIn("SECCOMP_RET_KILL_PROCESS", source)

    def test_launcher_has_no_implicit_network_mode(self):
        source = self._source()
        self.assertEqual(
            len(re.findall(r'--network",\s*"deny-all', source)),
            1,
        )
        self.assertNotIn('"allow-all"', source)
        self.assertNotIn('"default"', source)
        self.assertIn("AXYRON-ISOLATION-V1", source)

    def test_launcher_creates_private_network_namespace(self):
        source = self._source()
        self.assertIn("CLONE_NEWNET", source)
        self.assertIn("run_namespaced", source)


if __name__ == "__main__":
    unittest.main()
