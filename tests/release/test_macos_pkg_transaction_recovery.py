#!/usr/bin/env python3
"""Exercise macOS PKG recovery from a persisted, partially moved transaction.

The fixture models process death after two managed directories have been moved
to the sibling backup. It then invokes the production recover() implementation.
No production environment variables or test-only branches are added.
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.release import macos_pkg_transaction as transaction


class LaunchAgent:
    def __init__(self, loaded: bool):
        self.loaded = loaded

    def __call__(self, *args: str) -> subprocess.CompletedProcess[str]:
        action = args[0]
        if action == "print":
            if self.loaded:
                return subprocess.CompletedProcess(args, 0, "service loaded", "")
            return subprocess.CompletedProcess(args, 113, "", "Could not find service")
        if action == "bootout":
            self.loaded = False
            return subprocess.CompletedProcess(args, 0, "", "")
        if action == "bootstrap":
            self.loaded = True
            return subprocess.CompletedProcess(args, 0, "", "")
        raise AssertionError(f"Unexpected launchctl action: {args!r}")


class MacOSPackageRecoveryAcceptance(unittest.TestCase):
    def run_recovery_case(self, previously_loaded: bool) -> None:
        with tempfile.TemporaryDirectory(prefix="axyron-macos-recovery-") as temp:
            home = Path(temp)
            prefix = home / "Library" / "Application Support" / "Axyron-Core"
            prefix.mkdir(parents=True)
            plist = home / "Library" / "LaunchAgents" / transaction.PLIST_NAME
            plist.parent.mkdir(parents=True)
            previous_plist = b"<?xml version='1.0'?><plist><dict><key>Label</key><string>old</string></dict></plist>"
            plist.write_bytes(previous_plist)

            # Customer-owned data is deliberately outside the managed runtime set.
            for relative, value in (
                ("config/service.json", '{"port":8765}'),
                ("trust/core-license-keys.json", '{"schema":1,"keys":[]}'),
                ("state/customer.txt", "customer-state-preserved"),
                ("logs/customer.log", "customer-log-preserved"),
            ):
                target = prefix / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(value, encoding="utf-8")

            backup = prefix.parent / ".Axyron-Core.upgrade-backup"
            backup.mkdir(mode=0o700)
            for name in transaction.MANAGED:
                managed = prefix / name
                managed.mkdir()
                (managed / "runtime-marker.txt").write_text(
                    f"previous-{name}", encoding="utf-8"
                )

            # Simulate an abrupt process death after the first two os.replace calls.
            for name in transaction.MANAGED[:2]:
                (backup / name).parent.mkdir(parents=True, exist_ok=True)
                (prefix / name).rename(backup / name)
            journal = prefix.parent / ".Axyron-Core.upgrade-transaction.json"
            record = {
                "schema": 1,
                "phase": "installing",
                "uid": 501,
                "previous_managed": list(transaction.MANAGED),
                "previous_loaded": previously_loaded,
                "previous_plist": base64.b64encode(previous_plist).decode("ascii"),
            }
            journal.write_text(json.dumps(record), encoding="utf-8")

            launch_agent = LaunchAgent(loaded=False)
            with patch("pathlib.PosixPath.home", return_value=home), patch.object(
                transaction, "launchctl", side_effect=launch_agent
            ):
                transaction.recover(prefix)

            for name in transaction.MANAGED:
                marker = prefix / name / "runtime-marker.txt"
                self.assertEqual(marker.read_text(encoding="utf-8"), f"previous-{name}")
            self.assertEqual(plist.read_bytes(), previous_plist)
            self.assertEqual(launch_agent.loaded, previously_loaded)
            self.assertFalse(journal.exists(), "recovery must retire the transaction journal")
            self.assertFalse(backup.exists(), "recovery must retire the rollback backup")
            self.assertEqual((prefix / "config/service.json").read_text(), '{"port":8765}')
            self.assertEqual(
                (prefix / "trust/core-license-keys.json").read_text(),
                '{"schema":1,"keys":[]}',
            )
            self.assertEqual(
                (prefix / "state/customer.txt").read_text(), "customer-state-preserved"
            )
            self.assertEqual(
                (prefix / "logs/customer.log").read_text(), "customer-log-preserved"
            )

    def test_recovers_partial_upgrade_and_restarts_previously_loaded_agent(self):
        self.run_recovery_case(previously_loaded=True)

    def test_recovers_partial_upgrade_without_starting_previously_stopped_agent(self):
        self.run_recovery_case(previously_loaded=False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
