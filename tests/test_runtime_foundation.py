from __future__ import annotations
import asyncio
import unittest
from core.contracts import AgentManifest, TaskRequest, TaskStatus
from core.agent_runtime.base import Agent
from core.event_bus.bus import Event, EventBus
from core.orchestrator.engine import Orchestrator
from core.policy_engine.decision import DenyAllAuthorizer, PolicyDecision
from core.state.store import InMemoryStateStore


class _Agent:
    manifest = AgentManifest("test-agent", "Test agent", frozenset({"inventory"}))
    async def execute(self, task: TaskRequest) -> dict[str, object]:
        return {"target": task.target, "observed": True}


class _Allow:
    async def authorize(self, task: TaskRequest, agent_id: str) -> PolicyDecision:
        return PolicyDecision(True, "test-only authorization")


class RuntimeFoundationTests(unittest.TestCase):
    def test_task_rejects_blank_target(self) -> None:
        with self.assertRaises(ValueError):
            TaskRequest("inventory", " ", "local-user")

    def test_event_bus_dispatches_by_name(self) -> None:
        bus, received = EventBus(), []
        bus.subscribe("test.event", received.append)
        event = Event("test.event", "correlation-1")
        bus.publish(event)
        self.assertEqual(received, [event])

    def test_deny_all_is_default_safe_policy(self) -> None:
        async def run() -> None:
            store = InMemoryStateStore()
            engine = Orchestrator(authorizer=DenyAllAuthorizer(), state=store, events=EventBus())
            engine.register(_Agent())
            result = await engine.submit(TaskRequest("inventory", "localhost", "local-user"))
            self.assertEqual(result.status, TaskStatus.FAILED)
            self.assertIn("denied", result.error.lower())
        asyncio.run(run())

    def test_authorized_task_executes_and_persists(self) -> None:
        async def run() -> None:
            store = InMemoryStateStore()
            engine = Orchestrator(authorizer=_Allow(), state=store, events=EventBus())
            engine.register(_Agent())
            task = TaskRequest("inventory", "localhost", "test")
            result = await engine.submit(task)
            self.assertEqual(result.status, TaskStatus.SUCCEEDED)
            self.assertEqual((await store.get(task.task_id)).output["observed"], True)
        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
