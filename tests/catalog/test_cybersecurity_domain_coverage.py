import unittest
from core.catalog.runtime import CatalogRuntime
from core.catalog.registries import AgentRegistry

class CybersecurityDomainCoverageTests(unittest.TestCase):
    def test_all_cybersecurity_skills_execute(self):
        r=CatalogRuntime(); ar=AgentRegistry()
        cyber=[a for a in ar.list_agents() if a.domain=='cybersecurity']
        self.assertEqual(len(cyber),20)
        count=0
        for a in cyber:
            for s in ar.list_skills(a.agent_id):
                out=r.execute_skill(agent_id=a.agent_id, skill_id=s.skill_id, payload={'target':'example.com','parameters':{'authorized':False,'content':'ok','text':'ok','logs':'INFO ok'}})
                self.assertEqual(out['status'],'ok')
                self.assertEqual(out['agent_id'],a.agent_id)
                self.assertEqual(out['skill_id'],s.skill_id)
                self.assertIsInstance(out['result'],dict)
                count+=1
        self.assertEqual(count,100)

if __name__=='__main__': unittest.main()
