from __future__ import annotations

import unittest
import asyncio

from core.contracts import AgentManifest, TaskRequest, TaskStatus
from core.event_bus.bus import EventBus
from core.orchestrator.engine import Orchestrator
from core.policy_engine.decision import PolicyDecision
from core.state.store import InMemoryStateStore
from core.agent_runtime.lifecycle import (
    AgentLifecycle,
    AgentLifecycleManager,
    AgentResourceBudget,
)


class AgentLifecycleTests(unittest.TestCase):
    def test_valid_lifecycle_and_resource_accounting(self):
        manager = AgentLifecycleManager()
        manager.register("agent", AgentResourceBudget(max_concurrent=1, max_executions=2))
        manager.transition("agent", AgentLifecycle.STARTING)
        manager.transition("agent", AgentLifecycle.RUNNING)
        started = manager.begin_execution("agent")
        manager.finish_execution("agent", started, failed=False)

        snapshot = manager.snapshot("agent")
        self.assertEqual(snapshot.lifecycle, AgentLifecycle.RUNNING)
        self.assertEqual(snapshot.completed_executions, 1)
        self.assertEqual(snapshot.active_executions, 0)

    def test_concurrency_budget_is_enforced(self):
        manager = AgentLifecycleManager()
        manager.register("agent")
        manager.transition("agent", AgentLifecycle.STARTING)
        manager.transition("agent", AgentLifecycle.RUNNING)
        started = manager.begin_execution("agent")
        with self.assertRaises(RuntimeError):
            manager.begin_execution("agent")
        manager.finish_execution("agent", started, failed=True)
        self.assertEqual(manager.snapshot("agent").failed_executions, 1)

    def test_orchestrator_accounts_completed_agent_execution(self):
        class Allow:
            async def authorize(self, task, agent_id, **kwargs):
                return PolicyDecision(True, "test")
            async def revalidate(self, task, agent_id, **kwargs):
                return PolicyDecision(True, "test")

        class Agent:
            manifest = AgentManifest("accounted", "Accounted", frozenset({"inventory"}))
            async def execute(self, task):
                return {"ok": True}

        async def run():
            engine = Orchestrator(authorizer=Allow(), state=InMemoryStateStore(), events=EventBus())
            engine.register(Agent())
            result = await engine.submit(TaskRequest("inventory", "localhost", "test"))
            snapshot = engine.agent_resource_snapshot("accounted")
            self.assertEqual(result.status, TaskStatus.SUCCEEDED)
            self.assertEqual(snapshot.completed_executions, 1)
            self.assertEqual(snapshot.active_executions, 0)

        asyncio.run(run())

    def test_invalid_transition_and_revocation_fail_closed(self):
        manager = AgentLifecycleManager()
        manager.register("agent")
        with self.assertRaises(RuntimeError):
            manager.transition("agent", AgentLifecycle.RUNNING)
        manager.revoke("agent")
        self.assertEqual(manager.snapshot("agent").lifecycle, AgentLifecycle.REVOKED)
        with self.assertRaises(RuntimeError):
            manager.begin_execution("agent")


if __name__ == "__main__":
    unittest.main()
