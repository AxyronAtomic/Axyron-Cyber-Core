from __future__ import annotations

import unittest

from core.agent_runtime.linux_isolation import (
    LinuxIsolationBackendEvidence,
    LinuxIsolationReadiness,
)
from core.agent_runtime.platform_isolation import (
    LinuxIsolationEnforcer,
    MacOSIsolationEnforcer,
    PlatformIsolationUnavailable,
    WindowsIsolationEnforcer,
)


def backend_evidence(
    *,
    seccomp_filter_installed: bool = True,
    private_network_namespace: bool = True,
) -> LinuxIsolationBackendEvidence:
    return LinuxIsolationBackendEvidence(
        namespace_helper_sha256="a" * 64,
        trusted_rootfs_sha256="b" * 64,
        cgroup_v2_attached=True,
        seccomp_filter_installed=seccomp_filter_installed,
        private_mount_namespace=True,
        private_network_namespace=private_network_namespace,
    )


def ready_linux(
    *,
    evidence: LinuxIsolationBackendEvidence | None = None,
) -> LinuxIsolationReadiness:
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
        backend_evidence=evidence,
    )


class PlatformIsolationTests(unittest.TestCase):
    def test_linux_does_not_claim_production_without_backend_evidence(self):
        enforcer = LinuxIsolationEnforcer(ready_linux())
        self.assertFalse(enforcer.capabilities().production_ready)
        with self.assertRaises(PlatformIsolationUnavailable):
            enforcer.require_production()

    def test_raw_backend_boolean_is_not_an_api(self):
        readiness = ready_linux()
        self.assertFalse(hasattr(readiness, "backend_enforced"))

    def test_linux_production_requires_verified_backend_evidence(self):
        enforcer = LinuxIsolationEnforcer(ready_linux(evidence=backend_evidence()))
        capabilities = enforcer.require_production()
        self.assertTrue(capabilities.production_ready)
        self.assertTrue(capabilities.cpu_memory_pid_enforcement)
        self.assertTrue(capabilities.syscall_enforcement)
        self.assertTrue(capabilities.filesystem_enforcement)
        self.assertTrue(capabilities.network_enforcement)

    def test_invalid_backend_evidence_is_not_production(self):
        evidence = backend_evidence(seccomp_filter_installed=False)
        self.assertFalse(evidence.verified)
        self.assertFalse(
            LinuxIsolationEnforcer(ready_linux(evidence=evidence))
            .capabilities()
            .production_ready
        )

    def test_linux_partial_readiness_is_not_production(self):
        evidence = backend_evidence(private_network_namespace=False)
        capabilities = LinuxIsolationEnforcer(ready_linux(evidence=evidence)).capabilities()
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
