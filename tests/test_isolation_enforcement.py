from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from core.agent_runtime.isolation import (
    FailClosedIsolationEnforcer,
    IsolationPolicy,
    IsolationUnavailable,
    LinuxCgroupV2Enforcer,
)


class IsolationEnforcementTests(unittest.TestCase):
    def test_policy_rejects_invalid_limits(self):
        with self.assertRaises(ValueError):
            IsolationPolicy(memory_max_bytes=1024)
        with self.assertRaises(ValueError):
            IsolationPolicy(pids_max=0)

    def test_fail_closed_enforcer_never_falls_back_to_accounting(self):
        with self.assertRaises(IsolationUnavailable):
            FailClosedIsolationEnforcer().prepare("agent-a", IsolationPolicy())

    def test_linux_enforcer_requires_delegated_controls(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "cgroup.controllers").write_text("cpu memory pids", encoding="ascii")
            enforcer = LinuxCgroupV2Enforcer(root)
            with self.assertRaises(IsolationUnavailable):
                enforcer.prepare("agent-a", IsolationPolicy())

    def test_linux_enforcer_refuses_missing_delegation(self):
        with TemporaryDirectory() as directory:
            enforcer = LinuxCgroupV2Enforcer(directory)
            with self.assertRaisesRegex(
                IsolationUnavailable, "delegated cgroup root is unavailable|required cgroup control is unavailable"
            ):
                enforcer.prepare("agent-a", IsolationPolicy())


if __name__ == "__main__":
    unittest.main()
