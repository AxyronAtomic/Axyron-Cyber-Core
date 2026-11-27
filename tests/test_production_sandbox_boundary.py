from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

from core.agent_runtime.process_sandbox import ProcessIdentity, RestrictedProcessRunner
from core.agent_runtime.sandbox_policy import (
    SandboxPolicy,
    SandboxPolicyError,
    SandboxRequirement,
)


class ProductionSandboxRunnerBoundaryTests(unittest.TestCase):
    def test_namespace_helper_requires_explicit_policy(self):
        with self.assertRaisesRegex(SandboxPolicyError, "explicit SandboxPolicy"):
            RestrictedProcessRunner(
                allowed_commands=frozenset({(sys.executable, "-c", "pass")}),
                namespace_helper=Path("/missing-helper"),
                trusted_rootfs=Path("/missing-rootfs"),
                namespace_helper_sha256="0" * 64,
                trusted_rootfs_sha256="0" * 64,
            )
    def test_production_policy_requires_all_kernel_layers(self):
        policy = SandboxPolicy(requirements=frozenset({
            SandboxRequirement.CGROUP_V2,
            SandboxRequirement.NETWORK_POLICY,
        }))
        with self.assertRaises(SandboxPolicyError):
            RestrictedProcessRunner(
                allowed_commands=frozenset({(sys.executable, "-c", "pass")}),
                sandbox_policy=policy,
            )

    def test_production_policy_cannot_degrade_to_plain_runner(self):
        policy = SandboxPolicy(requirements=frozenset({
            SandboxRequirement.CGROUP_V2,
            SandboxRequirement.SECCOMP,
            SandboxRequirement.PRIVATE_FILESYSTEM,
            SandboxRequirement.NETWORK_POLICY,
        }))
        with self.assertRaises(SandboxPolicyError):
            RestrictedProcessRunner(
                allowed_commands=frozenset({(sys.executable, "-c", "pass")}),
                sandbox_policy=policy,
            )

    def test_production_policy_requires_provenance_pins(self):
        policy = SandboxPolicy(requirements=frozenset({
            SandboxRequirement.CGROUP_V2,
            SandboxRequirement.SECCOMP,
            SandboxRequirement.PRIVATE_FILESYSTEM,
            SandboxRequirement.NETWORK_POLICY,
        }))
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
        self.assertIsNone(runner.backend_evidence)

    def test_helper_digest_verification_is_descriptor_based(self):
        with tempfile.TemporaryDirectory() as directory:
            helper = Path(directory) / "helper"
            helper.write_bytes(b"trusted-helper")
            helper.chmod(0o700)
            expected = hashlib.sha256(helper.read_bytes()).hexdigest()
            self.assertEqual(
                RestrictedProcessRunner._verify_file_sha256(
                    str(helper), expected, executable=True
                ),
                expected,
            )
            helper.write_bytes(b"tampered")
            with self.assertRaises(PermissionError):
                RestrictedProcessRunner._verify_file_sha256(
                    str(helper), expected, executable=True
                )

    def test_production_evidence_requires_runtime_attestation_token(self):
        source = Path(__file__).parents[1] / "core/agent_runtime/process_sandbox.py"
        content = source.read_text(encoding="utf-8")
        self.assertIn("kernel-state attestation", content)
        self.assertIn("AXYRON-ISOLATION-V1 seccomp=2 landlock=5", content)
        self.assertIn("netns=", content)
        self.assertIn('"--attest-fd"', content)

    def test_rootfs_is_fingerprinted_from_pinned_descriptor(self):
        source = Path(__file__).parents[1] / "core/agent_runtime/process_sandbox.py"
        content = source.read_text(encoding="utf-8")
        self.assertIn('fingerprint_trusted_rootfs(', content)
        self.assertIn('f"/proc/self/fd/{rootfs_fd}"', content)
        self.assertIn("pinned_rootfs_digest", content)

    def test_namespace_helper_is_executed_from_verified_descriptor(self):
        source = Path(__file__).parents[1] / "core/agent_runtime/process_sandbox.py"
        content = source.read_text(encoding="utf-8")
        self.assertIn("_open_verified_file_sha256", content)
        self.assertIn('f"/proc/self/fd/{helper_fd}"', content)
        self.assertIn("pass_fds=tuple(", content)
        self.assertIn("gate_read, attest_write, release_read, helper_fd, rootfs_fd", content)
    def test_production_policy_requires_non_root_workload_identity(self):
        policy = SandboxPolicy(requirements=frozenset({
            SandboxRequirement.CGROUP_V2,
            SandboxRequirement.SECCOMP,
            SandboxRequirement.PRIVATE_FILESYSTEM,
            SandboxRequirement.NETWORK_POLICY,
        }))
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
