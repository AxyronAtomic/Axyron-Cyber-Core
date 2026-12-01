import unittest

from core.catalog.runtime_matrix import build_runtime_matrix


class RuntimeMatrix40070Tests(unittest.TestCase):
    def test_all_skills_and_tools_are_reported_without_claiming_execution(self):
        report = build_runtime_matrix()
        self.assertEqual(report["summary"]["skills"]["total"], 400)
        self.assertEqual(report["summary"]["skills"]["DECLARED"], 394)
        self.assertEqual(report["summary"]["skills"]["FALLBACK_REVIEW"], 6)
        self.assertEqual(report["summary"]["skills"]["FAIL"], 0)
        self.assertEqual(report["summary"]["skills"]["execution_not_run"], 400)
        self.assertEqual(report["summary"]["tools"]["total"], 70)
        self.assertEqual(report["summary"]["tools"]["REGISTERED"], 70)
        self.assertEqual(report["summary"]["tools"]["FAIL"], 0)
        self.assertEqual(report["summary"]["tools"]["execution_not_run"], 70)
        self.assertIn("does not execute", report["execution_note"].lower())
        self.assertTrue(all(row["execution_status"] == "NOT_RUN_AUTHORIZATION_REQUIRED" for row in report["skills"]))
        self.assertTrue(all(row["execution_status"] == "NOT_RUN_AUTHORIZATION_REQUIRED" for row in report["tools"]))


if __name__ == "__main__":
    unittest.main()
