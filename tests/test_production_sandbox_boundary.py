from __future__ import annotations

import sys
import unittest
from pathlib import Path

from core.agent_runtime.process_sandbox import ProcessIdentity, RestrictedProcessRunner
from core.agent_runtime.sandbox_policy import (
    SandboxPolicy,
    SandboxPolicyError,
    SandboxRequirement,
)


class ProductionSandboxRunnerBoundaryTests(unittest.TestCase):
    def test_production_policy_requires_all_kernel_layers(self):
        policy = SandboxPolicy(
            requirements=frozenset({SandboxRequirement.CGROUP_V2})
        )
        with self.assertRaises(SandboxPolicyError):
            RestrictedProcessRunner(
                allowed_commands=frozenset({(sys.executable, "-c", "pass")}),
                sandbox_policy=policy,
            )

    def test_production_policy_cannot_degrade_to_plain_runner(self):
        policy = SandboxPolicy(
            requirements=frozenset({
                SandboxRequirement.CGROUP_V2,
                SandboxRequirement.SECCOMP,
                SandboxRequirement.PRIVATE_FILESYSTEM,
                SandboxRequirement.NETWORK_POLICY,
            })
        )
        with self.assertRaises(SandboxPolicyError):
            RestrictedProcessRunner(
                allowed_commands=frozenset({(sys.executable, "-c", "pass")}),
                sandbox_policy=policy,
            )

    def test_production_policy_requires_provenance_pins(self):
        policy = SandboxPolicy(
            requirements=frozenset({
                SandboxRequirement.CGROUP_V2,
                SandboxRequirement.SECCOMP,
                SandboxRequirement.PRIVATE_FILESYSTEM,
                SandboxRequirement.NETWORK_POLICY,
            })
        )
        with self.assertRaises(SandboxPolicyError):
            RestrictedProcessRunner(
                allowed_commands=frozenset({(sys.executable, "-c", "pass")}),
                sandbox_policy=policy,
                namespace_helper=Path("/missing-helper"),
                trusted_rootfs=Path("/missing-rootfs"),
                cgroup_root=Path("/missing-cgroup"),
                workload_identity=ProcessIdentity(uid=1001, gid=1001),
            )

    def test_plain_runner_remains_explicitly_non_production(self):
        runner = RestrictedProcessRunner(
            allowed_commands=frozenset({(sys.executable, "-c", "pass")})
        )
        self.assertIsNotNone(runner.allowed_commands)

    def test_production_policy_requires_non_root_workload_identity(self):
        policy = SandboxPolicy(
            requirements=frozenset({
                SandboxRequirement.CGROUP_V2,
                SandboxRequirement.SECCOMP,
                SandboxRequirement.PRIVATE_FILESYSTEM,
                SandboxRequirement.NETWORK_POLICY,
            })
        )
        with self.assertRaises(SandboxPolicyError):
            RestrictedProcessRunner(
                allowed_commands=frozenset({(sys.executable, "-c", "pass")}),
                sandbox_policy=policy,
                namespace_helper=Path("/missing-helper"),
                trusted_rootfs=Path("/missing-rootfs"),
                cgroup_root=Path("/missing-cgroup"),
            )


if __name__ == "__main__":
    unittest.main()
