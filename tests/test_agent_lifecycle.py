from __future__ import annotations

import unittest
import asyncio
import tempfile
from pathlib import Path
from types import SimpleNamespace

from core.contracts import AgentManifest, TaskRequest, TaskStatus
from core.event_bus.bus import EventBus
from core.orchestrator.engine import Orchestrator
from core.policy_engine.decision import PolicyDecision
from core.state.store import InMemoryStateStore
from core.memory.store import SQLiteOperationalMemoryStore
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

    def test_orchestrator_rejects_output_if_agent_is_revoked_during_execution(self):
        class RevokeAfterDispatch:
            def __init__(self):
                self.revalidations = 0
            async def authorize(self, task, agent_id, **kwargs):
                return PolicyDecision(True, "initial authorization")
            async def revalidate(self, task, agent_id, **kwargs):
                self.revalidations += 1
                if self.revalidations == 1:
                    return PolicyDecision(True, "pre-dispatch valid")
                return PolicyDecision(False, "agent-revoked-during-execution")

        class Agent:
            manifest = AgentManifest("revoked-mid-run", "Revoked", frozenset({"inventory"}))
            async def execute(self, task):
                return {"sensitive_result": "must not be accepted"}

        async def run():
            authorizer = RevokeAfterDispatch()
            engine = Orchestrator(authorizer=authorizer, state=InMemoryStateStore(), events=EventBus())
            engine.register(Agent())
            result = await engine.submit(TaskRequest("inventory", "localhost", "test"))
            snapshot = engine.agent_resource_snapshot("revoked-mid-run")
            self.assertEqual(result.status, TaskStatus.FAILED)
            self.assertIn("output rejected", result.error)
            self.assertEqual(snapshot.failed_executions, 1)
            self.assertEqual(snapshot.active_executions, 0)

        asyncio.run(run())

    def test_orchestrator_memory_is_scoped_to_explicit_case(self):
        class Allow:
            async def authorize(self, task, agent_id, **kwargs):
                return PolicyDecision(True, "test")
            async def revalidate(self, task, agent_id, **kwargs):
                return PolicyDecision(True, "test")

        class MemoryAgent:
            manifest = AgentManifest("memory-scope", "Memory Scope", frozenset({"inventory"}))
            def __init__(self):
                self.received = []
            async def execute_with_context(self, task, context):
                self.received.append(context.memory)
                return {"ok": True}

        async def run():
            with tempfile.TemporaryDirectory() as directory:
                store = SQLiteOperationalMemoryStore(Path(directory) / "memory.sqlite3")
                try:
                    await store.append(case_id="case-a", task_id="old-a", principal_id="alice",
                                       source="finding", content="inventory localhost case-a evidence")
                    await store.append(case_id="case-b", task_id="old-b", principal_id="alice",
                                       source="finding", content="inventory localhost case-b secret")
                    agent = MemoryAgent()
                    engine = Orchestrator(
                        authorizer=Allow(), state=InMemoryStateStore(), events=EventBus(),
                        memory_store=store,
                    )
                    engine.register(agent)
                    auth_context = SimpleNamespace(
                        principal=SimpleNamespace(principal_id="alice"),
                    )
                    scoped = await engine.submit(TaskRequest(
                        "inventory", "localhost", "alice", {"case_id": "case-a"},
                    ), auth_context=auth_context)
                    unscoped = await engine.submit(TaskRequest(
                        "inventory", "localhost", "alice",
                    ), auth_context=auth_context)
                    self.assertEqual(scoped.status, TaskStatus.SUCCEEDED)
                    self.assertEqual(unscoped.status, TaskStatus.SUCCEEDED)
                    self.assertEqual(
                        {entry.case_id for entry in agent.received[0].entries},
                        {"case-a"},
                    )
                    self.assertIsNone(agent.received[1])
                finally:
                    await store.close()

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


    def test_failed_execution_consumes_total_execution_budget(self):
        manager = AgentLifecycleManager()
        manager.register("agent", AgentResourceBudget(max_executions=1))
        manager.transition("agent", AgentLifecycle.STARTING)
        manager.transition("agent", AgentLifecycle.RUNNING)
        started = manager.begin_execution("agent")
        manager.finish_execution("agent", started, failed=True)
        snapshot = manager.snapshot("agent")
        self.assertEqual(snapshot.failed_executions, 1)
        with self.assertRaisesRegex(RuntimeError, "execution budget exhausted"):
            manager.begin_execution("agent")

    def test_runtime_budget_exhaustion_fails_agent(self):
        from unittest.mock import patch
        manager = AgentLifecycleManager()
        manager.register("agent", AgentResourceBudget(max_runtime_seconds=1.0))
        manager.transition("agent", AgentLifecycle.STARTING)
        manager.transition("agent", AgentLifecycle.RUNNING)
        with patch("core.agent_runtime.lifecycle.time.monotonic", side_effect=[10.0, 12.0]):
            started = manager.begin_execution("agent")
            manager.finish_execution("agent", started, failed=False)
        self.assertEqual(manager.snapshot("agent").lifecycle, AgentLifecycle.FAILED)

    def test_revocation_remains_terminal_after_active_execution_finishes(self):
        from unittest.mock import patch
        manager = AgentLifecycleManager()
        manager.register("agent", AgentResourceBudget(max_runtime_seconds=0.5))
        manager.transition("agent", AgentLifecycle.STARTING)
        manager.transition("agent", AgentLifecycle.RUNNING)
        with patch("core.agent_runtime.lifecycle.time.monotonic", side_effect=[10.0, 12.0]):
            started = manager.begin_execution("agent")
            manager.revoke("agent")
            manager.finish_execution("agent", started, failed=False)
        self.assertEqual(manager.snapshot("agent").lifecycle, AgentLifecycle.REVOKED)
        with self.assertRaises(RuntimeError):
            manager.begin_execution("agent")

    def test_resource_budgets_reject_non_finite_or_wrong_types(self):
        for kwargs in (
            {"max_concurrent": True},
            {"max_concurrent": 1.5},
            {"max_executions": False},
            {"max_executions": 1.5},
            {"max_runtime_seconds": float("nan")},
            {"max_runtime_seconds": float("inf")},
            {"max_runtime_seconds": True},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                AgentResourceBudget(**kwargs)

    def test_finish_execution_rejects_invalid_accounting_inputs(self):
        manager = AgentLifecycleManager()
        manager.register("agent")
        manager.transition("agent", AgentLifecycle.STARTING)
        manager.transition("agent", AgentLifecycle.RUNNING)
        started = manager.begin_execution("agent")
        with self.assertRaises(ValueError):
            manager.finish_execution("agent", float("nan"), failed=False)
        with self.assertRaises(TypeError):
            manager.finish_execution("agent", started, failed=1)
        manager.finish_execution("agent", started, failed=False)
        self.assertEqual(manager.snapshot("agent").active_executions, 0)


if __name__ == "__main__":
    unittest.main()
