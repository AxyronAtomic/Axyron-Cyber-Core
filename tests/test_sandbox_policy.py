from __future__ import annotations

import unittest

from core.agent_runtime.sandbox_policy import (
    SandboxCapabilities,
    SandboxNetworkMode,
    SandboxPlatform,
    SandboxPolicy,
    SandboxPolicyError,
    SandboxRequirement,
    validate_capabilities,
)


class SandboxPolicyTests(unittest.TestCase):
    def setUp(self):
        self.requirements = frozenset({
            SandboxRequirement.CGROUP_V2,
            SandboxRequirement.SECCOMP,
            SandboxRequirement.PRIVATE_FILESYSTEM,
            SandboxRequirement.NETWORK_POLICY,
        })

    def test_missing_kernel_capability_fails_closed(self):
        policy = SandboxPolicy(requirements=self.requirements)
        capabilities = SandboxCapabilities(
            platform=SandboxPlatform.LINUX,
            enforced=frozenset({SandboxRequirement.CGROUP_V2}),
            helper_identity="sha256:" + "a" * 64,
        )
        with self.assertRaises(SandboxPolicyError):
            validate_capabilities(policy, capabilities)

    def test_deny_all_network_policy_must_be_explicit(self):
        with self.assertRaisesRegex(ValueError, "network-policy"):
            SandboxPolicy(requirements=frozenset({SandboxRequirement.CGROUP_V2}))

    def test_only_deny_all_network_mode_is_supported(self):
        self.assertEqual(SandboxNetworkMode.DENY_ALL.value, "deny-all")
        self.assertEqual(
            SandboxPolicy(requirements=self.requirements).network_mode,
            SandboxNetworkMode.DENY_ALL,
        )

    def test_unsupported_platform_fails_closed(self):
        policy = SandboxPolicy(requirements=self.requirements)
        capabilities = SandboxCapabilities(
            platform=SandboxPlatform.UNSUPPORTED,
            enforced=frozenset(),
        )
        with self.assertRaises(SandboxPolicyError):
            validate_capabilities(policy, capabilities)

    def test_windows_and_macos_cannot_claim_linux_backend_proof(self):
        policy = SandboxPolicy(requirements=self.requirements)
        for platform in (SandboxPlatform.WINDOWS, SandboxPlatform.MACOS):
            capabilities = SandboxCapabilities(
                platform=platform,
                enforced=self.requirements,
                helper_identity="sha256:" + "a" * 64,
            )
            with self.assertRaises(SandboxPolicyError):
                validate_capabilities(policy, capabilities)

    def test_complete_proof_requires_pinned_helper_identity(self):
        policy = SandboxPolicy(requirements=self.requirements)
        capabilities = SandboxCapabilities(
            platform=SandboxPlatform.LINUX,
            enforced=self.requirements,
        )
        with self.assertRaisesRegex(SandboxPolicyError, "pinned helper"):
            validate_capabilities(policy, capabilities)

    def test_complete_linux_capability_proof_is_accepted(self):
        policy = SandboxPolicy(requirements=self.requirements)
        capabilities = SandboxCapabilities(
            platform=SandboxPlatform.LINUX,
            enforced=self.requirements,
            helper_identity="sha256:" + "a" * 64,
        )
        validate_capabilities(policy, capabilities)

    def test_unknown_requirement_types_are_rejected(self):
        with self.assertRaises(TypeError):
            SandboxPolicy(requirements=frozenset({"seccomp"}))


if __name__ == "__main__":
    unittest.main()
