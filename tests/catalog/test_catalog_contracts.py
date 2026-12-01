import unittest
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.catalog.runtime import CatalogRuntime


class CatalogContractsTests(unittest.TestCase):
    def test_catalog_counts(self):
        ar = AgentRegistry()
        tr = ToolCatalogRegistry()
        self.assertEqual(len(ar.list_agents()), 80)
        self.assertEqual(len(ar.list_skills()), 400)
        self.assertEqual(len(tr.list_tools()), 70)
        for agent in ar.list_agents():
            self.assertEqual(len(agent.skills), 5)
            self.assertTrue(agent.agent_id.startswith("agent."))
        ids = [tool.tool_id for tool in tr.list_tools()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_direct_skill_execution_is_disabled(self):
        runtime = CatalogRuntime()
        agent = runtime.agents.list_agents()[0]
        skill = runtime.agents.list_skills(agent.agent_id)[0]
        with self.assertRaisesRegex(PermissionError, "direct-catalog-execution-disabled"):
            runtime.execute_skill(
                agent_id=agent.agent_id,
                skill_id=skill.skill_id,
                payload={"target": "example.com", "parameters": {}},
            )

    def test_unknown_skill_rejected(self):
        runtime = CatalogRuntime()
        agent = runtime.agents.list_agents()[0]
        with self.assertRaises(ValueError):
            runtime.execute_skill(
                agent_id=agent.agent_id,
                skill_id="skill.nope",
                payload={"target": "x", "parameters": {}},
            )


if __name__ == "__main__":
    unittest.main()
