import unittest

from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.catalog.runtime import CatalogRuntime
from core.catalog.skill_tool_requirements import FALLBACK_REVIEW_REQUIRED


class CybersecurityDomainCoverageTests(unittest.TestCase):
    def test_all_cybersecurity_skills_have_registered_tool_scopes(self):
        agents = AgentRegistry()
        tool_ids = {tool.tool_id for tool in ToolCatalogRegistry().list_tools()}
        cyber = [agent for agent in agents.list_agents() if agent.domain == "cybersecurity"]
        self.assertEqual(len(cyber), 20)
        count = 0
        for agent in cyber:
            for skill in agents.list_skills(agent.agent_id):
                self.assertNotIn(skill.skill_id, FALLBACK_REVIEW_REQUIRED)
                self.assertTrue(skill.allowed_tools, skill.skill_id)
                self.assertTrue(set(skill.allowed_tools) <= set(agent.allowed_tools), skill.skill_id)
                self.assertTrue(set(skill.allowed_tools) <= tool_ids, skill.skill_id)
                count += 1
        self.assertEqual(count, 100)

    def test_catalog_runtime_does_not_execute_skills_directly(self):
        runtime = CatalogRuntime()
        agent = next(item for item in runtime.agents.list_agents() if item.domain == "cybersecurity")
        skill = runtime.agents.list_skills(agent.agent_id)[0]
        with self.assertRaisesRegex(PermissionError, "direct-catalog-execution-disabled"):
            runtime.execute_skill(
                agent_id=agent.agent_id,
                skill_id=skill.skill_id,
                payload={"target": "example.com", "parameters": {}},
            )


if __name__ == "__main__":
    unittest.main()
