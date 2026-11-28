import asyncio, unittest
from core.catalog.domain_smoke import run_domain_smoke

class CatalogDomainE2ETests(unittest.TestCase):
    def test_all_domains_have_no_failures(self):
        r=asyncio.run(run_domain_smoke(limit_per_domain=1))
        self.assertEqual(r['summary']['FAIL'],0)
        self.assertGreaterEqual(len(r['domains']),7)
        for dom,info in r['domains'].items():
            self.assertIn(info['status'],{'PASS','PARTIAL'})
            self.assertTrue(info['agents'])

if __name__=='__main__': unittest.main()
