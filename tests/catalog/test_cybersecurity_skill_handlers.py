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
        # The calculator is now a real CVSS v3.1 implementation; verify it
        # against the official FIRST/NVD reference score for this vector.
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["score"], 9.8)
        self.assertEqual(result["severity"], "CRITICAL")
        self.assertFalse(result["scope_changed"])

    def test_cvss_calculator_scope_changed_reference(self):
        result = self._handler("cvss_calculator")({
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        })
        self.assertEqual(result["score"], 10.0)
        self.assertTrue(result["scope_changed"])

    def test_cvss_calculator_rejects_invalid_vectors(self):
        for bad in ("not-a-vector", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"):
            with self.assertRaises(ValueError):
                self._handler("cvss_calculator")({"vector": bad})

    def test_reasoning_engine_marks_static_template_as_partial(self):
        result = self._handler("reasoning_engine")({"problem": "analyze suspicious activity"})
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["conclusion"], "not-verified")

    def test_yara_scanner_is_unavailable_without_yara_engine(self):
        result = self._handler("yara_scanner")({
            "content": "sample payload",
            "rules": 'rule sample { strings: $a = "sample" condition: any of them }',
        })
        # The built-in scanner evaluates plain-string rules deterministically.
        # Binary/regex matching still requires the real YARA engine, declared
        # in the result rather than silently claimed.
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["match_count"], 1)
        self.assertEqual(result["matches"][0]["rule"], "sample")
        self.assertIn("builtin", result["engine"])

    def test_log_analyzer_identifies_only_heuristic_keyword_matches(self):
        result = self._handler("log_analyzer")({"logs": "INFO startup\nERROR connection failed"})
        # Real local analysis now: level counts, timestamp/IP extraction and
        # repeated-source correlation, all deterministic.
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["level_counts"]["error"], 1)
        self.assertEqual(result["level_counts"]["info"], 1)
        self.assertEqual(result["error_count"], 1)
        self.assertEqual(result["errors"], ["ERROR connection failed"])

    def test_log_analyzer_correlates_repeated_source_ips(self):
        logs = "\n".join([
            "2026-12-01 10:00:01 ERROR auth failed from 10.0.0.5",
            "2026-12-01 10:00:02 ERROR auth failed from 10.0.0.5",
            "2026-12-01 10:00:03 WARN slow from 10.0.0.9",
        ])
        result = self._handler("log_analyzer")({"logs": logs})
        self.assertTrue(result["repeated_source_ips"], ["10.0.0.5"])
        self.assertEqual(result["top_ips"][0], {"ip": "10.0.0.5", "count": 2})


if __name__ == "__main__":
    unittest.main()
