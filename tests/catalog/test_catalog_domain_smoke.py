import asyncio
import unittest

from core.catalog.domain_smoke import run_domain_smoke


class CatalogDomainSmokeTests(unittest.TestCase):
    def test_domain_smoke_reports_truthful_summary(self):
        report = asyncio.run(run_domain_smoke(domains=["ai_agents"], limit_per_domain=1))
        self.assertIn("summary", report)
        self.assertIn("ai_agents", report["domains"])
        self.assertIn(report["domains"]["ai_agents"]["status"], {"PASS", "PARTIAL", "FAIL"})
        total = sum(report["summary"][key] for key in ("PASS", "PARTIAL", "FAIL"))
        self.assertEqual(total, len(report["domains"]["ai_agents"]["agents"]))


if __name__ == "__main__":
    unittest.main()
