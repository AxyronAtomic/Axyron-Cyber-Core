import asyncio, unittest
from core.catalog.domain_smoke import run_domain_smoke

class CatalogDomainSmokeTests(unittest.TestCase):
    def test_domain_smoke_reports_summary(self):
        r=asyncio.run(run_domain_smoke(domains=['ai_agents'], limit_per_domain=1))
        self.assertIn('summary', r)
        self.assertEqual(r['summary']['FAIL'], 0)
        self.assertIn('ai_agents', r['domains'])

if __name__=='__main__': unittest.main()
