import unittest

from core.catalog.approval_validation import run_catalog_approval_validation


class CatalogApprovalValidationTests(unittest.TestCase):
    def test_previously_blocked_domains_execute_with_scoped_one_shot_approval(self):
        report = run_catalog_approval_validation()

        self.assertTrue(report["ok"], report)
        self.assertEqual(report["summary"], {"PASS": 1, "PARTIAL": 2, "FAIL": 0})
        self.assertTrue(report["audit_chain_valid"])
        self.assertFalse(report["production_credentials_used"])
        self.assertFalse(report["external_targets_contacted"])
        self.assertFalse(report["approval_replay_allowed"])

        by_domain = {item["domain"]: item for item in report["results"]}
        self.assertEqual(
            set(by_domain),
            {"ai_agents", "cybersecurity", "software_engineering"},
        )
        self.assertEqual(by_domain["software_engineering"]["status"], "PASS")
        self.assertTrue(by_domain["software_engineering"]["approval_replay_rejected"])
        for domain in ("ai_agents", "cybersecurity"):
            self.assertEqual(by_domain[domain]["status"], "PARTIAL")
            self.assertEqual(by_domain[domain]["tool_status"], "unavailable")
            self.assertTrue(by_domain[domain]["approval_replay_rejected"])


if __name__ == "__main__":
    unittest.main()
