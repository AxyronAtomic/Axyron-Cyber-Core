from __future__ import annotations

import unittest

from core.agent_runtime.linux_isolation import LinuxIsolationReadiness
from core.agent_runtime.platform_isolation import (
    LinuxIsolationEnforcer,
    MacOSIsolationEnforcer,
    PlatformIsolationUnavailable,
    WindowsIsolationEnforcer,
)


def ready_linux(*, backend_enforced: bool) -> LinuxIsolationReadiness:
    return LinuxIsolationReadiness(
        is_linux=True,
        user_namespace_interface=True,
        mount_namespace_interface=True,
        pid_namespace_interface=True,
        network_namespace_interface=True,
        cgroup_v2_interface=True,
        cgroup_controllers=("cpu", "memory", "pids"),
        cgroup_required_controllers=True,
        cgroup_delegation_writable=True,
        seccomp_interface=True,
        seccomp_required_actions=True,
        backend_enforced=backend_enforced,
    )


class PlatformIsolationTests(unittest.TestCase):
    def test_linux_does_not_claim_production_without_backend_proof(self):
        enforcer = LinuxIsolationEnforcer(
            ready_linux(backend_enforced=False)
        )
        self.assertFalse(enforcer.capabilities().production_ready)
        with self.assertRaises(PlatformIsolationUnavailable):
            enforcer.require_production()

    def test_linux_production_requires_backend_proof(self):
        enforcer = LinuxIsolationEnforcer(
            ready_linux(backend_enforced=True)
        )
        capabilities = enforcer.require_production()
        self.assertTrue(capabilities.production_ready)
        self.assertTrue(capabilities.cpu_memory_pid_enforcement)
        self.assertTrue(capabilities.syscall_enforcement)
        self.assertTrue(capabilities.filesystem_enforcement)
        self.assertTrue(capabilities.network_enforcement)

    def test_linux_partial_readiness_is_not_production(self):
        partial = LinuxIsolationReadiness(
            is_linux=True,
            user_namespace_interface=True,
            mount_namespace_interface=True,
            pid_namespace_interface=True,
            network_namespace_interface=False,
            cgroup_v2_interface=True,
            cgroup_controllers=("cpu", "memory", "pids"),
            cgroup_required_controllers=True,
            cgroup_delegation_writable=True,
            seccomp_interface=True,
            seccomp_required_actions=True,
            backend_enforced=True,
        )
        capabilities = LinuxIsolationEnforcer(partial).capabilities()
        self.assertFalse(capabilities.network_enforcement)
        self.assertFalse(capabilities.production_ready)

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
