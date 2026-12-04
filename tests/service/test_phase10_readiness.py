import json, os, stat, subprocess, sys, tempfile, unittest
from pathlib import Path

from core.platform.client import PlatformAPIClient
from core.service.os_service import render_launchd_plist, render_windows_service_commands
from core.service.systemd import render_systemd_user_unit
from core.state.paths import prepare_state_directory


class Phase10ReadinessTests(unittest.TestCase):
    def test_platform_client_requires_https(self):
        with self.assertRaises(ValueError):
            PlatformAPIClient("http://127.0.0.1:8080")

    def test_platform_client_rejects_credentials_in_url(self):
        with self.assertRaises(ValueError):
            PlatformAPIClient("https://user:pass@example.com")

    def test_prepare_state_directory_posix_0700(self):
        if os.name != "posix":
            self.skipTest("posix only")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "state" / "db.sqlite3"
            prepare_state_directory(p)
            mode = stat.S_IMODE(p.parent.stat().st_mode)
            self.assertEqual(mode, 0o700)

    def test_systemd_unit_hardening(self):
        u = render_systemd_user_unit(exec_start="axyron-core serve")
        self.assertIn("NoNewPrivileges=true", u)
        self.assertIn("PrivateTmp=true", u)

    def test_launchd_windows_render(self):
        p = render_launchd_plist(label="com.axyron", program_arguments=[sys.executable,"serve"], working_directory="/tmp", stdout_path="/tmp/a", stderr_path="/tmp/b")
        self.assertIn("RunAtLoad", p)
        c = render_windows_service_commands(service_name="Axyron", bin_path="C:\\a.exe")
        self.assertIn("sc.exe create", c["install"])

    def test_diagnostics_no_secrets(self):
        out = subprocess.check_output([sys.executable, "-m", "core.cli", "diagnostics"], text=True, cwd=str(Path(__file__).resolve().parents[2]))
        d = json.loads(out)
        s = json.dumps(d).lower()
        for k in ["password","secret","token","credential","api_key"]:
            self.assertNotIn(f'"{k}"', s)


if __name__ == "__main__":
    unittest.main()
