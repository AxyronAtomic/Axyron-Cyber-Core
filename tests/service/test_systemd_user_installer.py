import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "scripts" / "service" / "install_systemd_user.sh"


class SystemdUserInstallerIntegrationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.home = root / "home"
        self.config_home = root / "xdg-config"
        self.state_home = root / "xdg-state"
        self.prefix = root / "prefix"
        bindir = root / "bin"
        venv_bin = self.prefix / "venv" / "bin"
        self.config = self.prefix / "config" / "service.json"
        self.unit = self.config_home / "systemd" / "user" / "axyron-core.service"
        self.log = root / "systemctl.log"
        self.fragment_file = root / "fragment-path"
        self.home.mkdir()
        bindir.mkdir()
        venv_bin.mkdir(parents=True)
        (self.prefix / "config").mkdir(parents=True, exist_ok=True)
        (self.prefix / "trust").mkdir(parents=True, exist_ok=True)
        keys = self.prefix / "trust" / "license-keys.json"
        keys.write_text('{"schema":1}\n')
        self.config.write_text(json.dumps({
            "license_required": True,
            "license_public_keys_path": str(keys),
            "port": 8765,
        }))
        (venv_bin / "python").symlink_to(sys.executable)
        executable = venv_bin / "axyron-core"
        executable.write_text("#!/bin/sh\nexit 0\n")
        executable.chmod(0o755)
        fake = bindir / "systemctl"
        fake.write_text("""#!/usr/bin/env bash
set -eu
printf '%s\\n' "$*" >> "$SYSTEMCTL_LOG"
case "$*" in
  "--version") echo "systemd 255" ;;
  "--user show-environment") exit 0 ;;
  "--user show --property=FragmentPath --value axyron-core.service") cat "$FRAGMENT_FILE" ;;
  "--user enable --now axyron-core.service") [[ "\${FAIL_ENABLE:-0}" != 1 ]] ;;
  "--user is-active --quiet axyron-core.service") exit 0 ;;
  *) exit 0 ;;
esac
""")
        fake.chmod(0o755)
        self.env = os.environ.copy()
        self.env.update({
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.config_home),
            "XDG_STATE_HOME": str(self.state_home),
            "PREFIX": str(self.prefix),
            "PATH": f"{bindir}{os.pathsep}{self.env.get('PATH', '')}",
            "SYSTEMCTL_LOG": str(self.log),
            "FRAGMENT_FILE": str(self.fragment_file),
        })
        self.fragment_file.write_text(str(self.unit) + "\n")

    def run_installer(self, **overrides):
        env = self.env.copy()
        env.update(overrides)
        return subprocess.run(
            ["bash", str(INSTALLER)], cwd=ROOT, env=env,
            text=True, capture_output=True, check=False,
        )

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def test_existing_unit_is_never_overwritten(self):
        self.unit.parent.mkdir(parents=True)
        self.unit.write_text("operator-owned unit\n")
        result = self.run_installer()
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertEqual(self.unit.read_text(), "operator-owned unit\n")
        self.assertNotIn("--user enable --now axyron-core.service", self.calls())

    def test_success_reloads_enables_and_checks_active_service(self):
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.unit.is_file())
        calls = self.calls()
        self.assertIn("--user daemon-reload", calls)
        self.assertIn("--user enable --now axyron-core.service", calls)
        self.assertIn("--user is-active --quiet axyron-core.service", calls)
        self.assertNotIn("--user disable --now axyron-core.service", calls)

    def test_enable_failure_rolls_back_owned_unit_and_service(self):
        result = self.run_installer(FAIL_ENABLE="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.unit.exists())
        calls = self.calls()
        self.assertIn("--user disable --now axyron-core.service", calls)
        self.assertGreaterEqual(calls.count("--user daemon-reload"), 2)

    def test_unexpected_fragment_path_never_disables_other_provider(self):
        foreign = self.unit.parent.parent.parent / "vendor" / "axyron-core.service"
        foreign.parent.mkdir(parents=True)
        foreign.write_text("[Service]\nExecStart=/vendor/axyron-core\n")
        self.fragment_file.write_text(str(foreign) + "\n")
        result = self.run_installer()
        self.assertEqual(result.returncode, 4, result.stdout + result.stderr)
        self.assertFalse(self.unit.exists())
        self.assertTrue(foreign.is_file())
        calls = self.calls()
        self.assertNotIn("--user enable --now axyron-core.service", calls)
        self.assertNotIn("--user disable --now axyron-core.service", calls)


if __name__ == "__main__":
    unittest.main()
