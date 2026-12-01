import unittest

from core.catalog.runtime import CatalogRuntime


class CatalogRuntimeFailClosedTests(unittest.TestCase):
    def setUp(self):
        self.runtime = CatalogRuntime()
        self.agent_id = "agent.asset_discovery_agent"
        self.skill_id = "skill.asset_discovery.network_asset_discovery"

    def test_direct_skill_execution_is_denied_without_kernel(self):
        with self.assertRaisesRegex(PermissionError, "direct-catalog-execution-disabled"):
            self.runtime.execute_skill(
                agent_id=self.agent_id,
                skill_id=self.skill_id,
                payload={"target": "example.invalid", "parameters": {}},
            )

    def test_unknown_agent_is_rejected_before_execution(self):
        with self.assertRaisesRegex(ValueError, "unknown agent"):
            self.runtime.execute_skill(
                agent_id="not-registered",
                skill_id=self.skill_id,
                payload={"target": "example.invalid", "parameters": {}},
            )

    def test_skill_cannot_be_used_by_another_agent(self):
        with self.assertRaisesRegex(ValueError, "unknown skill for agent"):
            self.runtime.execute_skill(
                agent_id="agent.network_security_agent",
                skill_id=self.skill_id,
                payload={"target": "example.invalid", "parameters": {}},
            )

    def test_invalid_payload_is_rejected_before_authorization_boundary(self):
        with self.assertRaisesRegex(ValueError, "skill input invalid"):
            self.runtime.execute_skill(
                agent_id=self.agent_id,
                skill_id=self.skill_id,
                payload={"parameters": {}},
            )


if __name__ == "__main__":
    unittest.main()
