import unittest
from core.catalog.runtime import CatalogRuntime
from core.catalog.registries import AgentRegistry

class AllDomainCoverageTests(unittest.TestCase):
    def test_all_400_skills_execute(self):
        r=CatalogRuntime(); ar=AgentRegistry()
        count=0
        for a in ar.list_agents():
            for s in ar.list_skills(a.agent_id):
                out=r.execute_skill(agent_id=a.agent_id, skill_id=s.skill_id, payload={'target':'example.com','parameters':{'authorized':False,'content':'ok','text':'ok','logs':'INFO ok'}})
                self.assertEqual(out['status'],'ok')
                self.assertIsInstance(out['result'],dict)
                self.assertIn('summary', out['result'])
                count+=1
        self.assertEqual(count,400)

if __name__=='__main__': unittest.main()
