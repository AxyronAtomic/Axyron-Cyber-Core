import asyncio, unittest
from core.catalog.registries import AgentRegistry
from core.catalog.smoke import run_catalog_smoke

class SkillToolEvidenceMatrixTests(unittest.TestCase):
    def test_each_domain_agent_smoke_reports_tool_auth(self):
        async def run():
            ar=AgentRegistry(); by_domain={}
            for a in ar.list_agents(): by_domain.setdefault(a.domain,a)
            for dom,agent in by_domain.items():
                r=await run_catalog_smoke(agent.agent_id)
                self.assertIn(r['status'],{'succeeded','failed','pending','cancelled'})
                self.assertIn('tool_auth',r)
        asyncio.run(run())

if __name__=='__main__': unittest.main()
