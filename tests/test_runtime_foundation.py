from __future__ import annotations
import asyncio
import unittest
from core.contracts import AgentManifest, TaskRequest, TaskStatus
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
    def test_task_rejects_blank_target(self):
        with self.assertRaises(ValueError): TaskRequest("inventory", " ", "local-user")
    def test_event_bus_dispatches_by_name(self):
        bus, received = EventBus(), []
        bus.subscribe("test.event", received.append)
        event = Event("test.event", "correlation-1"); bus.publish(event)
        self.assertEqual(received, [event])
    def test_deny_all_is_default_safe_policy(self):
        async def run():
            store=InMemoryStateStore(); engine=Orchestrator(authorizer=DenyAllAuthorizer(),state=store,events=EventBus()); engine.register(_Agent())
            result=await engine.submit(TaskRequest("inventory","localhost","local-user"))
            self.assertEqual(result.status,TaskStatus.FAILED); self.assertIn("denied",result.error.lower())
        asyncio.run(run())
    def test_running_state_is_persisted_before_agent_finishes(self):
        async def run():
            store=InMemoryStateStore(); entered=asyncio.Event(); release=asyncio.Event()
            class BlockingAgent(_Agent):
                async def execute(self,task): entered.set(); await release.wait(); return {"done":True}
            engine=Orchestrator(authorizer=_Allow(),state=store,events=EventBus()); engine.register(BlockingAgent())
            task=TaskRequest("inventory","localhost","test"); pending=asyncio.create_task(engine.submit(task)); await entered.wait()
            self.assertEqual((await store.get(task.task_id)).status,TaskStatus.RUNNING); release.set()
            self.assertEqual((await pending).status,TaskStatus.SUCCEEDED)
        asyncio.run(run())
    def test_duplicate_task_id_is_rejected(self):
        async def run():
            store=InMemoryStateStore(); engine=Orchestrator(authorizer=_Allow(),state=store,events=EventBus()); engine.register(_Agent())
            task=TaskRequest("inventory","localhost","test"); await engine.submit(task)
            with self.assertRaises(ValueError): await engine.submit(task)
        asyncio.run(run())
    def test_authorized_task_executes_and_persists(self):
        async def run():
            store=InMemoryStateStore(); engine=Orchestrator(authorizer=_Allow(),state=store,events=EventBus()); engine.register(_Agent())
            task=TaskRequest("inventory","localhost","test"); result=await engine.submit(task)
            self.assertEqual(result.status,TaskStatus.SUCCEEDED); self.assertTrue((await store.get(task.task_id)).output["observed"])
        asyncio.run(run())
    def test_concurrent_duplicate_submissions_only_execute_once(self):
        async def run():
            store=InMemoryStateStore(); calls=0
            class CountingAgent(_Agent):
                async def execute(self,task):
                    nonlocal calls; calls+=1; await asyncio.sleep(.02); return {"ok":True}
            engine=Orchestrator(authorizer=_Allow(),state=store,events=EventBus()); engine.register(CountingAgent())
            task=TaskRequest("inventory","localhost","test")
            results=await asyncio.gather(engine.submit(task),engine.submit(task),return_exceptions=True)
            self.assertEqual(calls,1); self.assertEqual(sum(isinstance(x,ValueError) for x in results),1)
        asyncio.run(run())

if __name__ == "__main__": unittest.main()
