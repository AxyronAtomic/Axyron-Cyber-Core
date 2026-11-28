import unittest
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.catalog.runtime import CatalogRuntime

class CatalogContractsTests(unittest.TestCase):
    def test_catalog_counts(self):
        ar=AgentRegistry(); tr=ToolCatalogRegistry()
        self.assertEqual(len(ar.list_agents()),80)
        self.assertEqual(len(ar.list_skills()),400)
        self.assertEqual(len(tr.list_tools()),68)
        for a in ar.list_agents():
            self.assertEqual(len(a.skills),5)
            self.assertTrue(a.agent_id.startswith('agent.'))
        ids=[t.tool_id for t in tr.list_tools()]
        self.assertEqual(len(ids),len(set(ids)))

    def test_skill_executes_structured_output(self):
        r=CatalogRuntime()
        a=r.agents.list_agents()[0]
        s=r.agents.list_skills(a.agent_id)[0]
        out=r.execute_skill(agent_id=a.agent_id,skill_id=s.skill_id,payload={"target":"example.com","parameters":{}})
        self.assertEqual(out["status"],"ok")
        self.assertEqual(out["agent_id"],a.agent_id)
        self.assertEqual(out["skill_id"],s.skill_id)
        self.assertIn("result",out)

    def test_unknown_skill_rejected(self):
        r=CatalogRuntime(); a=r.agents.list_agents()[0]
        with self.assertRaises(ValueError):
            r.execute_skill(agent_id=a.agent_id,skill_id="skill.nope",payload={"target":"x","parameters":{}})

if __name__=="__main__": unittest.main()
