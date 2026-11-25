from __future__ import annotations

import unittest

from core.agent_runtime.sandbox_policy import (
    SandboxCapabilities,
    SandboxPlatform,
    SandboxPolicy,
    SandboxPolicyError,
    SandboxRequirement,
    validate_capabilities,
)


class SandboxPolicyTests(unittest.TestCase):
    def test_missing_kernel_capability_fails_closed(self):
        policy = SandboxPolicy(
            requirements=frozenset({
                SandboxRequirement.CGROUP_V2,
                SandboxRequirement.SECCOMP,
                SandboxRequirement.PRIVATE_FILESYSTEM,
                SandboxRequirement.NETWORK_POLICY,
            })
        )
        capabilities = SandboxCapabilities(
            platform=SandboxPlatform.LINUX,
            enforced=frozenset({SandboxRequirement.CGROUP_V2}),
        )
        with self.assertRaises(SandboxPolicyError):
            validate_capabilities(policy, capabilities)

    def test_network_requires_explicit_policy(self):
        with self.assertRaises(ValueError):
            SandboxPolicy(
                requirements=frozenset({SandboxRequirement.CGROUP_V2}),
                allow_network=True,
            )

    def test_unsupported_platform_fails_closed(self):
        policy = SandboxPolicy(
            requirements=frozenset({SandboxRequirement.CGROUP_V2})
        )
        capabilities = SandboxCapabilities(
            platform=SandboxPlatform.UNSUPPORTED,
            enforced=frozenset(),
        )
        with self.assertRaises(SandboxPolicyError):
            validate_capabilities(policy, capabilities)

    def test_complete_capability_proof_is_accepted(self):
        requirements = frozenset({
            SandboxRequirement.CGROUP_V2,
            SandboxRequirement.SECCOMP,
            SandboxRequirement.PRIVATE_FILESYSTEM,
            SandboxRequirement.NETWORK_POLICY,
        })
        policy = SandboxPolicy(requirements=requirements)
        capabilities = SandboxCapabilities(
            platform=SandboxPlatform.LINUX,
            enforced=requirements,
            helper_identity="trusted-native-helper",
        )
        validate_capabilities(policy, capabilities)


if __name__ == "__main__":
    unittest.main()
