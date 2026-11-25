from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from core.contracts import AgentManifest, TaskRequest, TaskStatus, TaskResult
from core.event_bus.bus import EventBus
from core.orchestrator.engine import Orchestrator
from core.policy_engine.decision import PolicyDecision
from core.state.sqlite_store import SQLiteStateStore
from core.state.store import InMemoryStateStore


class _Allow:
    async def authorize(self, task, agent_id, **kwargs) -> PolicyDecision:
        return PolicyDecision(True, "test authorization")

    async def revalidate(self, task, agent_id, **kwargs) -> PolicyDecision:
        return PolicyDecision(True, "test revalidation")


class RuntimeRecoveryTests(unittest.IsolatedAsyncioTestCase):
    async def test_retry_backoff_is_bounded_and_injected(self):
        delays = []
        calls = 0

        class Flaky:
            manifest = AgentManifest(
                "retry-safe", "Retry safe", frozenset({"inventory"}), retry_safe=True
            )

            async def execute(self, task):
                nonlocal calls
                calls += 1
                if calls < 4:
                    raise RuntimeError("transient")
                return {"ok": True}

        async def sleeper(delay):
            delays.append(delay)

        engine = Orchestrator(
            authorizer=_Allow(),
            state=InMemoryStateStore(),
            events=EventBus(),
            max_attempts=4,
            trusted_retry_agent_ids=frozenset({"retry-safe"}),
            retry_backoff_seconds=1.0,
            retry_backoff_multiplier=3.0,
            max_retry_backoff_seconds=2.0,
            retry_sleeper=sleeper,
        )
        engine.register(Flaky())
        result = await engine.submit(TaskRequest("inventory", "localhost", "test"))

        self.assertEqual(result.status, TaskStatus.SUCCEEDED)
        self.assertEqual(calls, 4)
        self.assertEqual(delays, [1.0, 2.0, 2.0])

    async def test_forced_cancellation_marks_task_cancelled(self):
        entered = asyncio.Event()
        release = asyncio.Event()

        class Blocking:
            manifest = AgentManifest("blocking", "Blocking", frozenset({"inventory"}))

            async def execute(self, task):
                entered.set()
                await release.wait()
                return {"unsafe": True}

        store = InMemoryStateStore()
        engine = Orchestrator(authorizer=_Allow(), state=store, events=EventBus())
        engine.register(Blocking())
        task = TaskRequest("inventory", "localhost", "test")
        running = asyncio.create_task(engine.submit(task))
        await entered.wait()

        self.assertTrue(await engine.cancel_task(task.task_id, force=True))
        with self.assertRaises(asyncio.CancelledError):
            await running

        persisted = await store.get(task.task_id)
        self.assertEqual(persisted.status, TaskStatus.CANCELLED)
        release.set()

    async def test_durable_recovery_is_fail_closed_and_never_replays(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.db"
            store = SQLiteStateStore(path)
            task = TaskRequest("inventory", "localhost", "test")
            await store.create_if_absent(TaskResult(task.task_id, TaskStatus.PENDING))
            await store.save(TaskResult(task.task_id, TaskStatus.RUNNING))

            engine = Orchestrator(authorizer=_Allow(), state=store, events=EventBus())
            summary = await engine.recover_interrupted_tasks()

            self.assertEqual(summary.interrupted_tasks, 1)
            self.assertEqual(summary.replayed_tasks, 0)
            self.assertTrue(summary.manual_review_required)
            recovered = await store.get(task.task_id)
            self.assertEqual(recovered.status, TaskStatus.FAILED)
            self.assertIn("human review", recovered.error)
            store.close()


if __name__ == "__main__":
    unittest.main()
