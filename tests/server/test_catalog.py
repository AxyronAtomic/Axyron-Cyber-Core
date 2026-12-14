"""Entitlement-scoped catalog projection and analyze-mode eligibility."""
from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from core.server import catalog
from core.server.entitlements import EntitlementService

from tests.server.support import entitlement_token, make_db, make_keypair, write_keystore

AGENT = "agent.python_engineering_agent"
SKILL = "skill.python_engineering.type_safety"


class CatalogTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db = make_db(self.root)
        self.private, public = make_keypair()
        self.keystore = write_keystore(self.root / "keys.json", public)
        self.service = EntitlementService(self.db, keys_path=str(self.keystore), platform_client=None)
        self.db.execute(
            "INSERT INTO tenants(id,name,platform_account_id,status,created_at) VALUES(?,?,?,?,?)",
            ("tenant-1", "Tenant", "acct", "active", "2026-01-01T00:00:00+00:00"),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def entitlement(self, **kwargs):
        kwargs.setdefault("plan_id", "business_plus")
        token = entitlement_token(self.private, tenant_id="tenant-1", **kwargs)
        return self.service.ingest(token, expected_tenant_id="tenant-1")

    def test_agent_list_is_limited_by_enabled_agents(self) -> None:
        entitlement = self.entitlement(plan_id="starter")  # 5 agents
        listed = catalog.list_agents(entitlement)
        self.assertEqual(len(listed), 5)
        for item in listed:
            self.assertIn("agent_id", item)
            self.assertEqual(item["executable_modes"], ["analyze"])

    def test_explicit_agent_list_is_honoured(self) -> None:
        entitlement = self.entitlement(agents=[AGENT])
        listed = catalog.list_agents(entitlement)
        self.assertEqual([item["agent_id"] for item in listed], [AGENT])

    def test_agent_ceiling_is_defence_in_depth(self) -> None:
        # Only five agents are enabled, so an explicitly named agent later in the
        # registry must still be refused.
        entitlement = self.entitlement(plan_id="starter", agents=[AGENT])
        with self.assertRaises(catalog.CatalogError):
            catalog.require_agent_entitlement(entitlement, AGENT)

    def test_show_agent_lists_read_only_tools(self) -> None:
        entitlement = self.entitlement(agents=[AGENT])
        shown = catalog.show_agent(entitlement, AGENT)
        self.assertEqual(shown["execution_profiles"], ["analyze"])
        type_safety = next(s for s in shown["skills"] if s["skill_id"] == SKILL)
        self.assertIn("static_analyzer", type_safety["read_only_tools"])
        self.assertTrue(type_safety["analyze_available"])

    def test_show_unentitled_agent_is_refused(self) -> None:
        entitlement = self.entitlement(agents=[AGENT])
        with self.assertRaises(catalog.CatalogError):
            catalog.show_agent(entitlement, "agent.ai_security_agent")

    def test_tools_expose_execution_eligibility_not_permission(self) -> None:
        entitlement = self.entitlement(agents=[AGENT])
        tools = {item["tool_id"]: item for item in catalog.list_tools(entitlement)}
        self.assertTrue(tools["static_analyzer"]["executable_on_server"])
        self.assertFalse(tools["static_analyzer"]["requires_approval"])
        self.assertFalse(tools["shell_executor"]["executable_on_server"])
        self.assertTrue(tools["shell_executor"]["requires_approval"])
        self.assertEqual(len(tools), 70)

    def test_resolve_execution_analyze_with_explicit_skill(self) -> None:
        entitlement = self.entitlement(agents=[AGENT])
        plan = catalog.resolve_execution(entitlement, agent_id=AGENT, skill_id=SKILL, mode="analyze")
        self.assertEqual(plan.agent_id, AGENT)
        self.assertEqual(plan.skill_id, SKILL)
        self.assertEqual(plan.tools, ("static_analyzer",))
        self.assertGreater(plan.timeout_seconds, 0)

    def test_resolve_execution_auto_selects_read_only_skill(self) -> None:
        entitlement = self.entitlement(agents=[AGENT])
        plan = catalog.resolve_execution(entitlement, agent_id=AGENT, skill_id=None, mode="analyze")
        self.assertTrue(plan.tools)
        for tool in plan.tools:
            from core.catalog.tool_policy import tool_risk

            self.assertEqual(tool_risk(tool), "read_only")

    def test_unsupported_mode_is_rejected(self) -> None:
        entitlement = self.entitlement(agents=[AGENT])
        with self.assertRaises(catalog.CatalogError):
            catalog.resolve_execution(entitlement, agent_id=AGENT, skill_id=SKILL, mode="execute")

    def test_foreign_skill_is_rejected(self) -> None:
        entitlement = self.entitlement(agents=[AGENT])
        with self.assertRaises(catalog.CatalogError):
            catalog.resolve_execution(
                entitlement, agent_id=AGENT,
                skill_id="skill.python_engineering.async_programming", mode="analyze")

    def test_mutating_only_skill_has_no_analyze_path(self) -> None:
        entitlement = self.entitlement(agents=[AGENT])
        with self.assertRaises(catalog.CatalogError):
            catalog.resolve_execution(
                entitlement, agent_id=AGENT,
                skill_id="skill.python_engineering.python_application_development",
                mode="analyze")


if __name__ == "__main__":
    unittest.main()
