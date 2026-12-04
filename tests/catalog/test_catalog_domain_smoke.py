import asyncio
import unittest
from unittest.mock import patch

from core.catalog.domain_smoke import run_domain_smoke
from core.catalog.smoke import run_catalog_smoke


class CatalogDomainSmokeTests(unittest.TestCase):
    def test_domain_smoke_reports_truthful_summary(self):
        report = asyncio.run(run_domain_smoke(domains=["ai_agents"], limit_per_domain=1))
        self.assertIn("summary", report)
        self.assertIn("ai_agents", report["domains"])
        self.assertIn(report["domains"]["ai_agents"]["status"], {"PASS", "PARTIAL", "FAIL"})
        total = sum(report["summary"][key] for key in ("PASS", "PARTIAL", "FAIL"))
        self.assertEqual(total, len(report["domains"]["ai_agents"]["agents"]))

    def test_unavailable_adapter_is_reported_as_partial(self):
        async def unavailable(_agent_id):
            return {
                "status": "succeeded",
                "output": {
                    "status": "unavailable",
                    "result": {"status": "unavailable", "reason": "adapter-not-attached"},
                },
                "tool_auth": {},
            }

        with patch("core.catalog.domain_smoke.run_catalog_smoke", side_effect=unavailable):
            report = asyncio.run(run_domain_smoke(domains=["ai_agents"], limit_per_domain=1))

        self.assertEqual(report["domains"]["ai_agents"]["status"], "PARTIAL")
        self.assertEqual(report["summary"]["PARTIAL"], 1)
        self.assertEqual(report["summary"]["FAIL"], 0)

    def test_human_approval_denial_remains_a_failure_for_ci_audit(self):
        async def approval_block(_agent_id):
            return {
                "status": "succeeded",
                "output": {
                    "status": "blocked",
                    "result": {
                        "status": "blocked",
                        "errors": [{
                            "tool": "code_writer",
                            "error": "permission_denied",
                            "reason": "Tool invocation denied: human-approval-required",
                        }],
                    },
                },
                "tool_auth": {},
            }

        with patch("core.catalog.domain_smoke.run_catalog_smoke", side_effect=approval_block):
            report = asyncio.run(run_domain_smoke(domains=["ai_agents"], limit_per_domain=1))

        self.assertEqual(report["domains"]["ai_agents"]["status"], "FAIL")
        self.assertEqual(report["summary"]["FAIL"], 1)

    def test_cloud_manager_smoke_supplies_required_project_scope(self):
        result = asyncio.run(run_catalog_smoke("agent.ai_architect_agent"))

        # The tool schema and project scope are valid, but CI deliberately has
        # no live Railway bridge. The orchestrator must therefore fail closed
        # while preserving the adapter's explicit unavailable result.
        self.assertEqual(result["status"], "failed", msg=f"catalog smoke result: {result!r}")
        self.assertEqual(result["skill_id"], "skill.ai_architect.ai_resource_optimization")
        self.assertEqual(result["output"]["status"], "unavailable")
        self.assertEqual(result["output"]["result"]["status"], "unavailable")
        tool_result = result["output"]["result"]["tool_result"]
        self.assertEqual(tool_result["reason"], "platform-railway-bridge-not-attached")
        self.assertEqual(tool_result["provider"], "railway")
        self.assertEqual(tool_result["action"], "status")


if __name__ == "__main__":
    unittest.main()
