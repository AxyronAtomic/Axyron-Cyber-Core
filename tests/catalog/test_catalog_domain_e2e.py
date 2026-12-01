import asyncio
import unittest

from core.catalog.domain_smoke import run_domain_smoke


class CatalogDomainE2ETests(unittest.TestCase):
    def test_all_domains_report_truthful_outcomes(self):
        report = asyncio.run(run_domain_smoke(limit_per_domain=1))
        self.assertGreaterEqual(len(report["domains"]), 7)
        total = 0
        for domain, info in report["domains"].items():
            self.assertIn(info["status"], {"PASS", "PARTIAL", "FAIL"})
            self.assertTrue(info["agents"])
            for agent in info["agents"]:
                self.assertIn(agent["status"], {"PASS", "PARTIAL", "FAIL"})
                if agent["status"] == "FAIL":
                    self.assertTrue(agent.get("error"))
                total += 1
        self.assertEqual(
            sum(report["summary"][key] for key in ("PASS", "PARTIAL", "FAIL")),
            total,
        )


if __name__ == "__main__":
    unittest.main()
