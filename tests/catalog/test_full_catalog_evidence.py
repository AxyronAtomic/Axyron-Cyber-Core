import asyncio, unittest
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.catalog.smoke import run_catalog_smoke
from core.catalog.tool_policy import tool_risk
from core.catalog.matrix_report import build_matrix_report

class FullCatalogEvidenceTests(unittest.TestCase):
    def test_matrix_counts(self):
        r=build_matrix_report()
        self.assertEqual(r['catalog'], {'agents':80,'skills':400,'tools':70})
    def test_all_tool_risks_classified(self):
        tr=ToolCatalogRegistry()
        self.assertTrue(all(tool_risk(t.tool_id) in {'read_only','mutating','active_external'} for t in tr.list_tools()))
    def test_all_agents_smoke_reports_explicit_outcomes_without_claiming_pass(self):
        async def run():
            ar=AgentRegistry()
            for a in ar.list_agents():
                r=await run_catalog_smoke(a.agent_id)
                self.assertIn(r['status'],{'succeeded','failed'})
                if r['status']=='failed': self.assertTrue(r.get('error'))
                for tid,auth in r.get('tool_auth',{}).items():
                    self.assertIn('authorized',auth)
        asyncio.run(run())

if __name__=='__main__': unittest.main()
