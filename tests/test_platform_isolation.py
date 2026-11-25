from __future__ import annotations

import unittest

from core.agent_runtime.platform_isolation import (
    LinuxIsolationEnforcer,\n    MacOSIsolationEnforcer,
    PlatformIsolationUnavailable,
    WindowsIsolationEnforcer,
)


class PlatformIsolationTests(unittest.TestCase):
    def test_linux_does_not_claim_production_without_backend_proof(self):
        enforcer = LinuxIsolationEnforcer()
        self.assertFalse(enforcer.capabilities().production_ready)
        with self.assertRaises(PlatformIsolationUnavailable):
            enforcer.require_production()

    def test_windows_is_explicitly_not_production_ready(self):
        enforcer = WindowsIsolationEnforcer()
        self.assertFalse(enforcer.capabilities().production_ready)
        with self.assertRaises(PlatformIsolationUnavailable):
            enforcer.require_production()

    def test_macos_is_explicitly_not_production_ready(self):
        enforcer = MacOSIsolationEnforcer()
        self.assertFalse(enforcer.capabilities().production_ready)
        with self.assertRaises(PlatformIsolationUnavailable):
            enforcer.require_production()


if __name__ == "__main__":
    unittest.main()
