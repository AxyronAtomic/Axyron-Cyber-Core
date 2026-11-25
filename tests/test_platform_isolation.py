from __future__ import annotations

import unittest

from core.agent_runtime.platform_isolation import (
    MacOSIsolationEnforcer,
    PlatformIsolationUnavailable,
    WindowsIsolationEnforcer,
)


class PlatformIsolationTests(unittest.TestCase):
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
