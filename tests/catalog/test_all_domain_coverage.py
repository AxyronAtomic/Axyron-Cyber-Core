import unittest

from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.catalog.runtime import CatalogRuntime
from core.catalog.skill_tool_requirements import FALLBACK_REVIEW_REQUIRED


class AllDomainCoverageTests(unittest.TestCase):
    def test_all_400_skills_have_explicit_registered_authorized_tools(self):
        agents = AgentRegistry()
        tools = ToolCatalogRegistry()
        tool_ids = {tool.tool_id for tool in tools.list_tools()}
        count = 0

        for agent in agents.list_agents():
            for skill in agents.list_skills(agent.agent_id):
                declared = set(skill.allowed_tools)
                if skill.skill_id in FALLBACK_REVIEW_REQUIRED:
                    self.assertEqual(declared, set(), skill.skill_id)
                else:
                    self.assertTrue(declared, skill.skill_id)
                    self.assertTrue(declared <= set(agent.allowed_tools), skill.skill_id)
                    self.assertTrue(declared <= tool_ids, skill.skill_id)
                count += 1

            self.assertEqual(
                {skill.skill_id for skill in agents.list_skills(agent.agent_id) if not skill.allowed_tools},
                set(FALLBACK_REVIEW_REQUIRED) & {skill.skill_id for skill in agents.list_skills(agent.agent_id)},
            )

        self.assertEqual(count, 400)

    def test_direct_catalog_execution_is_denied(self):
        runtime = CatalogRuntime()
        agent = runtime.agents.list_agents()[0]
        skill = runtime.agents.list_skills(agent.agent_id)[0]

        with self.assertRaisesRegex(PermissionError, "direct-catalog-execution-disabled"):
            runtime.execute_skill(
                agent_id=agent.agent_id,
                skill_id=skill.skill_id,
                payload={"target": "example.com", "parameters": {}},
            )


if __name__ == "__main__":
    unittest.main()
