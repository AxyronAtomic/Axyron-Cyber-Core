from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from core.orchestrator.planning import (
    DelegationAuthority,
    PlanStep,
    PlanValidationError,
    TaskPlan,
    TaskPlanner,
)


class TaskPlanningTests(unittest.TestCase):
    def test_plan_is_bounded_and_dag_is_valid(self):
        planner = TaskPlanner(max_steps=2)
        plan = planner.create(
            "task-1",
            "principal-a",
            [
                PlanStep("collect", "collect", "host-a", "agent-a"),
                PlanStep("analyze", "analyze", "host-a", "agent-b", depends_on=("collect",)),
            ],
        )
        self.assertEqual([s.step_id for s in plan.ready_steps(set())], ["collect"])
        self.assertEqual([s.step_id for s in plan.ready_steps({"collect"})], ["analyze"])
        self.assertEqual(len(plan.digest), 64)

    def test_cycle_and_unknown_dependency_are_rejected(self):
        with self.assertRaises(PlanValidationError):
            TaskPlanner().create(
                "task-2", "principal-a",
                [PlanStep("a", "x", "t", "agent-a", depends_on=("b",)),
                 PlanStep("b", "x", "t", "agent-b", depends_on=("a",))],
            )
        with self.assertRaises(PlanValidationError):
            TaskPlanner().create(
                "task-3", "principal-a",
                [PlanStep("a", "x", "t", "agent-a", depends_on=("missing",))],
            )

    def test_handoff_is_scoped_expiring_and_single_use(self):
        accepted = []
        authority = DelegationAuthority(
            validator=lambda handoff: accepted.append(handoff) or True,
            ttl_seconds=10,
        )
        plan = TaskPlan(
            "task-4",
            "principal-a",
            (
                PlanStep("a", "x", "t", "agent-a"),
                PlanStep("b", "x", "t", "agent-b", depends_on=("a",)),
            ),
        )
        handoff = authority.issue(plan, plan.steps[1], source_agent_id="agent-a")
        receipt = authority.consume(
            handoff, plan=plan, destination_agent_id="agent-b"
        )
        self.assertEqual(receipt.step_id, "b")
        with self.assertRaises(PermissionError):
            authority.consume(handoff, plan=plan, destination_agent_id="agent-b")
        self.assertEqual(len(accepted), 1)

    def test_expired_handoff_and_missing_revalidation_are_denied(self):
        plan = TaskPlan(
            "task-5",
            "principal-a",
            (PlanStep("a", "x", "t", "agent-a"), PlanStep("b", "x", "t", "agent-b")),
        )
        authority = DelegationAuthority(ttl_seconds=1, validator=lambda _: True)
        handoff = authority.issue(plan, plan.steps[1], source_agent_id="agent-a")
        with self.assertRaises(PermissionError):
            authority.consume(
                handoff,
                plan=plan,
                destination_agent_id="agent-b",
                now=datetime.now(timezone.utc) + timedelta(seconds=2),
            )
        denied = DelegationAuthority()
        handoff2 = denied.issue(plan, plan.steps[1], source_agent_id="agent-a")
        with self.assertRaises(PermissionError):
            denied.consume(handoff2, plan=plan, destination_agent_id="agent-b")


if __name__ == "__main__":
    unittest.main()
