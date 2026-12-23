"""Agent identifiers must not trigger action/resource risk heuristics by substring."""
from __future__ import annotations

import unittest

from core.catalog.registries import AgentRegistry
from core.policy_engine.risk import RiskClassifier, RiskLevel


class AgentIdentifierRiskTests(unittest.TestCase):
    def test_agent_ids_do_not_trigger_state_changing_or_sensitive_risk(self) -> None:
        classifier = RiskClassifier()
        for agent_id in (
            "agent.container_security_agent",
            "agent.identity_security_agent",
        ):
            with self.subTest(agent_id=agent_id):
                task_type = f"agent.execute.{agent_id}"
                resource = f"task:{task_type}:."
                assessment = classifier.classify("task.execute", resource)
                self.assertEqual(assessment.level, RiskLevel.LOW)
                self.assertFalse(assessment.approval_required)
                self.assertEqual(assessment.reasons, ())

        registry = AgentRegistry()
        for agent in registry.list_agents():
            resource = f"task:agent.execute.{agent.agent_id}:."
            assessment = classifier.classify("task.execute", resource)
            self.assertFalse(
                assessment.approval_required,
                f"unexpected approval for {agent.agent_id}: {assessment.reasons}",
            )

    def test_real_state_changing_and_sensitive_actions_remain_high_risk(self) -> None:
        classifier = RiskClassifier()
        delete_assessment = classifier.classify("task.execute", "task:delete:host-1")
        self.assertEqual(delete_assessment.level, RiskLevel.CRITICAL)
        self.assertTrue(delete_assessment.approval_required)

        contain_assessment = classifier.classify("task.execute", "task:contain:host-1")
        self.assertEqual(contain_assessment.level, RiskLevel.HIGH)
        self.assertTrue(contain_assessment.approval_required)

        sensitive = classifier.classify("task.execute", "task:scan:production")
        self.assertEqual(sensitive.level, RiskLevel.HIGH)
        self.assertTrue(sensitive.approval_required)

        identity_admin = classifier.classify(
            "task.execute", "task:identity.principal.create:principal:alice"
        )
        self.assertEqual(identity_admin.level, RiskLevel.MEDIUM)
        self.assertFalse(identity_admin.approval_required)


if __name__ == "__main__":
    unittest.main()
