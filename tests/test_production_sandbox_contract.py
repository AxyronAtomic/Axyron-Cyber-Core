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
