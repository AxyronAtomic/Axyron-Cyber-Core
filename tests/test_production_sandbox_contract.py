from __future__ import annotations

from pathlib import Path
import unittest


class ProductionSandboxContractTests(unittest.TestCase):
    def test_production_requirement_set_is_complete_and_centralized(self):
        source = (Path(__file__).parents[1] / "core/agent_runtime/sandbox_policy.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("PRODUCTION_SANDBOX_REQUIREMENTS = frozenset({", source)
        for requirement in (
            "SandboxRequirement.CGROUP_V2",
            "SandboxRequirement.SECCOMP",
            "SandboxRequirement.PRIVATE_FILESYSTEM",
            "SandboxRequirement.NETWORK_POLICY",
        ):
            self.assertIn(requirement, source)

    def test_process_runner_consumes_centralized_requirement_set(self):
        source = (Path(__file__).parents[1] / "core/agent_runtime/process_sandbox.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("PRODUCTION_SANDBOX_REQUIREMENTS", source)
        self.assertIn(
            "if not PRODUCTION_SANDBOX_REQUIREMENTS.issubset(required):",
            source,
        )
        self.assertNotIn(
            "complete = frozenset({SandboxRequirement.CGROUP_V2",
            source,
        )

    def test_process_runner_binds_policy_rootfs_to_configured_trusted_rootfs(self):
        source = (Path(__file__).parents[1] / "core/agent_runtime/process_sandbox.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("sandbox_policy.read_only_root is None", source)
        self.assertIn("sandbox policy read_only_root does not match the configured trusted rootfs", source)
        self.assertIn("policy_root = sandbox_policy.read_only_root.expanduser().resolve(strict=True)", source)
        self.assertIn("configured_root = Path(trusted_rootfs).expanduser().resolve(strict=True)", source)

    def test_production_policy_requires_launcher_managed_writable_tmpfs(self):
        source = (Path(__file__).parents[1] / "core/agent_runtime/process_sandbox.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("if not sandbox_policy.writable_tmpfs:", source)
        self.assertIn(
            "production sandbox policy must allow only the launcher-managed writable tmpfs paths",
            source,
        )

    def test_namespace_isolation_cannot_use_implicit_production_defaults(self):
        source = (Path(__file__).parents[1] / "core/agent_runtime/process_sandbox.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("if self._namespace_helper is not None and sandbox_policy is None:", source)
        self.assertIn(
            "namespace isolation requires an explicit SandboxPolicy; implicit production sandbox defaults are forbidden",
            source,
        )

    def test_runner_validates_capability_proof_against_pinned_helper(self):
        source = (Path(__file__).parents[1] / "core/agent_runtime/process_sandbox.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("validate_capabilities(", source)
        self.assertIn("SandboxCapabilities(", source)
        self.assertIn("helper_identity=namespace_helper_sha256", source)
