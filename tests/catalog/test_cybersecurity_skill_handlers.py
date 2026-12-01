"""Unit-level tool tests; these do not represent authorized agent execution."""
import unittest

from core.catalog.tools import build_tool_specs


class CybersecurityToolHandlerStatusTests(unittest.TestCase):
    def _handler(self, tool_id):
        return next(spec.handler for spec in build_tool_specs() if spec.tool_id == tool_id)

    def test_cvss_calculator_does_not_claim_a_score(self):
        result = self._handler("cvss_calculator")({
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        })
        self.assertEqual(result["status"], "unavailable")
        self.assertIsNone(result["score"])

    def test_reasoning_engine_marks_static_template_as_partial(self):
        result = self._handler("reasoning_engine")({"problem": "analyze suspicious activity"})
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["conclusion"], "not-verified")

    def test_yara_scanner_is_unavailable_without_yara_engine(self):
        result = self._handler("yara_scanner")({
            "content": "sample",
            "rules": "rule sample { condition: true }",
        })
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["executed"])

    def test_log_analyzer_identifies_only_heuristic_keyword_matches(self):
        result = self._handler("log_analyzer")({"logs": "INFO startup\nERROR connection failed"})
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["error_count"], 1)
        self.assertIn("keyword-heuristic-only", result["reason"])


if __name__ == "__main__":
    unittest.main()
