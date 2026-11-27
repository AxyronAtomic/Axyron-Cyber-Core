import os, subprocess, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

class PackagingArtifactsTests(unittest.TestCase):
    def test_install_scripts_exist(self):
        for p in ["scripts/install/linux.sh","scripts/install/macos.sh","scripts/install/windows.ps1","scripts/release/build_deb.sh","scripts/release/verify_installer.sh"]:
            self.assertTrue((ROOT/p).exists(), p)

    def test_deb_contains_service_and_cli(self):
        deb = ROOT/"dist/pkg/axyron-core_0.1.0_amd64.deb"
        if not deb.exists():
            self.skipTest("deb not built in workspace")
        out = subprocess.check_output(["dpkg-deb","-c",str(deb)], text=True)
        self.assertIn("/usr/bin/axyron-core", out)
        self.assertIn("axyron-core.service", out)


if __name__ == "__main__":
    unittest.main()
