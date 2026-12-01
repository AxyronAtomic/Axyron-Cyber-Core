from __future__ import annotations
import asyncio
import unittest
from core.contracts import AgentManifest, TaskRequest, TaskStatus
from core.state.sqlite_store import SQLiteStateStore
import tempfile
from pathlib import Path
from core.event_bus.bus import Event, EventBus
from core.orchestrator.engine import Orchestrator
from core.policy_engine.decision import DenyAllAuthorizer, PolicyDecision
from core.state.store import CancellationPendingError, InMemoryStateStore

class _Agent:
    manifest = AgentManifest("test-agent", "Test agent", frozenset({"inventory"}))
    async def execute(self, task: TaskRequest) -> dict[str, object]:
        return {"target": task.target, "observed": True}
class _Allow:
    async def authorize(self, task: TaskRequest, agent_id: str, **kwargs) -> PolicyDecision:
        return PolicyDecision(True, "test-only authorization")
    async def revalidate(self, task: TaskRequest, agent_id: str, **kwargs) -> PolicyDecision:
        return PolicyDecision(True, "test-only revalidation")
    def validate_auth_context(self, context, principal_id) -> bool:
        # The test stub issues no credentials, so there is no live context to
        # validate; returning True keeps the orchestration path exercised.
        return True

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
            self.assertEqual(result.status,TaskStatus.FAILED); self.assertTrue("denied" in result.error.lower() or "deny" in result.error.lower())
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

    def test_agent_can_acknowledge_durable_cooperative_cancellation(self):
        async def run(path):
            store=SQLiteStateStore(path)
            entered=asyncio.Event()
            class CooperativeAgent(_Agent):
                async def execute_with_context(self, task, context):
                    entered.set()
                    while not await context.cancellation_requested():
                        await asyncio.sleep(0.005)
                    await context.raise_if_cancelled()
                    return {"unreachable":True}
            engine=Orchestrator(authorizer=_Allow(),state=store,events=EventBus())
            engine.register(CooperativeAgent())
            task=TaskRequest("inventory","localhost","test")
            running=asyncio.create_task(engine.submit(task))
            await entered.wait()
            self.assertTrue(await engine.cancel_task(task.task_id))
            result=await running
            self.assertEqual(result.status,TaskStatus.CANCELLED)
            self.assertTrue(await store.is_cancel_requested(task.task_id))
            self.assertFalse(await engine.cancel_task(task.task_id))
            store.close()
        with tempfile.TemporaryDirectory() as directory:
            asyncio.run(run(Path(directory)/"state.db"))

    def test_checkpointable_agent_persists_checkpoint_during_execution(self):
        async def run(path):
            store=SQLiteStateStore(path)
            class CheckpointAgent(_Agent):
                async def execute_with_context(self, task, context):
                    record=await context.checkpoint({"stage":"enumeration","completed":3})
                    return {"checkpoint_sequence":record.sequence}
            engine=Orchestrator(authorizer=_Allow(),state=store,events=EventBus())
            engine.register(CheckpointAgent())
            task=TaskRequest("inventory","localhost","test")
            result=await engine.submit(task)
            records=await store.list_checkpoints(task.task_id)
            self.assertEqual(result.status,TaskStatus.SUCCEEDED)
            self.assertEqual(result.output["checkpoint_sequence"],1)
            self.assertEqual(len(records),1)
            self.assertTrue(await store.verify_checkpoint(records[0]))
            store.close()
        with tempfile.TemporaryDirectory() as directory:
            asyncio.run(run(Path(directory)/"state.db"))

    def test_checkpoint_capability_expires_when_agent_returns(self):
        async def run(path):
            store=SQLiteStateStore(path)
            captured=[]
            class CaptureAgent(_Agent):
                async def execute_with_context(self, task, context):
                    captured.append(context)
                    return {"done":True}
            engine=Orchestrator(authorizer=_Allow(),state=store,events=EventBus())
            engine.register(CaptureAgent())
            await engine.submit(TaskRequest("inventory","localhost","test"))
            with self.assertRaises(RuntimeError):
                await captured[0].checkpoint({"late":True})
            store.close()
        with tempfile.TemporaryDirectory() as directory:
            asyncio.run(run(Path(directory)/"state.db"))

    def test_checkpointable_agent_fails_closed_without_durable_store(self):
        async def run():
            class CheckpointAgent(_Agent):
                async def execute_with_context(self, task, context):
                    await context.checkpoint({"stage":1})
                    return {}
            engine=Orchestrator(authorizer=_Allow(),state=InMemoryStateStore(),events=EventBus())
            engine.register(CheckpointAgent())
            result=await engine.submit(TaskRequest("inventory","localhost","test"))
            self.assertEqual(result.status,TaskStatus.FAILED)
            self.assertTrue(result.error)
        asyncio.run(run())


    def test_retry_is_disabled_by_default_for_non_idempotent_agents(self):
        async def run():
            calls=0
            class FlakyAgent(_Agent):
                async def execute(self, task):
                    nonlocal calls
                    calls += 1
                    raise RuntimeError("side effect outcome unknown")
            engine=Orchestrator(authorizer=_Allow(),state=InMemoryStateStore(),events=EventBus(),max_attempts=3)
            engine.register(FlakyAgent())
            result=await engine.submit(TaskRequest("inventory","localhost","test"))
            self.assertEqual(result.status,TaskStatus.FAILED)
            self.assertEqual(calls,1)
        asyncio.run(run())

    def test_retry_requires_explicit_agent_manifest_opt_in(self):
        async def run():
            calls=0
            class RetrySafeAgent(_Agent):
                manifest=AgentManifest("retry-safe","Retry safe",frozenset({"inventory"}),retry_safe=True)
                async def execute(self, task):
                    nonlocal calls
                    calls+=1
                    if calls==1: raise RuntimeError("transient")
                    return {"ok":True}
            engine=Orchestrator(authorizer=_Allow(),state=InMemoryStateStore(),events=EventBus(),
                                max_attempts=2, trusted_retry_agent_ids=frozenset({"retry-safe"}))
            engine.register(RetrySafeAgent())
            result=await engine.submit(TaskRequest("inventory","localhost","test"))
            self.assertEqual(result.status,TaskStatus.SUCCEEDED)
            self.assertEqual(calls,2)
        asyncio.run(run())



    def test_manifest_cannot_grant_itself_retry_authority(self):
        async def run():
            calls=0
            class SelfDeclaredRetryAgent(_Agent):
                manifest=AgentManifest("untrusted-retry","Untrusted retry",frozenset({"inventory"}),retry_safe=True)
                async def execute(self, task):
                    nonlocal calls
                    calls += 1
                    raise RuntimeError("unknown side-effect outcome")
            engine=Orchestrator(authorizer=_Allow(),state=InMemoryStateStore(),
                                events=EventBus(),max_attempts=3)
            engine.register(SelfDeclaredRetryAgent())
            result=await engine.submit(TaskRequest("inventory","localhost","test"))
            self.assertEqual(result.status,TaskStatus.FAILED)
            self.assertEqual(calls,1)
        asyncio.run(run())

    def test_checkpoint_capability_from_failed_attempt_stays_revoked(self):
        async def run(path):
            store=SQLiteStateStore(path)
            captured=[]
            second_attempt=asyncio.Event()
            release=asyncio.Event()
            class RetryAgent(_Agent):
                manifest=AgentManifest("retry-context","Retry context",frozenset({"inventory"}),retry_safe=True)
                async def execute_with_context(self, task, context):
                    captured.append(context)
                    if len(captured)==1:
                        raise RuntimeError("retry")
                    second_attempt.set()
                    await release.wait()
                    return {"ok":True}
            engine=Orchestrator(authorizer=_Allow(),state=store,events=EventBus(),
                                max_attempts=2, trusted_retry_agent_ids=frozenset({"retry-context"}))
            engine.register(RetryAgent())
            task=asyncio.create_task(engine.submit(TaskRequest("inventory","localhost","test")))
            await second_attempt.wait()
            with self.assertRaises(RuntimeError):
                await captured[0].checkpoint({"stale":True})
            release.set()
            self.assertEqual((await task).status,TaskStatus.SUCCEEDED)
            store.close()
        with tempfile.TemporaryDirectory() as directory:
            asyncio.run(run(Path(directory)/"state.db"))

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



    def test_ignored_cancellation_cannot_commit_success_in_memory(self):
        async def run():
            store = InMemoryStateStore()
            entered, release = asyncio.Event(), asyncio.Event()
            class IgnoringAgent(_Agent):
                async def execute(self, task):
                    entered.set()
                    await release.wait()
                    return {"done": True}
            engine = Orchestrator(authorizer=_Allow(), state=store, events=EventBus())
            engine.register(IgnoringAgent())
            task = TaskRequest("inventory", "localhost", "test")
            running = asyncio.create_task(engine.submit(task))
            await entered.wait()
            self.assertTrue(await engine.cancel_task(task.task_id))
            release.set()
            result = await running
            self.assertEqual(result.status, TaskStatus.FAILED)
            self.assertTrue("did not acknowledge" in result.error or "Cancellation became pending before success" in result.error)
            self.assertNotEqual((await store.get(task.task_id)).status, TaskStatus.SUCCEEDED)
        asyncio.run(run())

    def test_sqlite_atomically_rejects_success_after_cancel_request(self):
        async def run(path):
            store = SQLiteStateStore(path)
            task = TaskRequest("inventory", "localhost", "test")
            from datetime import datetime, timezone
            from core.contracts import TaskResult
            await store.create_if_absent(TaskResult(task.task_id, TaskStatus.PENDING))
            await store.save(TaskResult(task.task_id, TaskStatus.RUNNING))
            self.assertTrue(await store.request_cancel(task.task_id))
            with self.assertRaises(CancellationPendingError):
                await store.save(TaskResult(task.task_id, TaskStatus.SUCCEEDED, output={"unsafe": True}))
            self.assertEqual((await store.get(task.task_id)).status, TaskStatus.RUNNING)
            store.close()
        with tempfile.TemporaryDirectory() as directory:
            asyncio.run(run(Path(directory) / "state.db"))

    def test_sqlite_full_orchestration_rejects_success_after_ignored_cancellation(self):
        async def run(path):
            store = SQLiteStateStore(path)
            entered, release = asyncio.Event(), asyncio.Event()
            class IgnoringAgent(_Agent):
                async def execute(self, task):
                    entered.set()
                    await release.wait()
                    return {"unsafe_success": True}
            engine = Orchestrator(authorizer=_Allow(), state=store, events=EventBus())
            engine.register(IgnoringAgent())
            task = TaskRequest("inventory", "localhost", "test")
            pending = asyncio.create_task(engine.submit(task))
            await entered.wait()
            self.assertTrue(await engine.cancel_task(task.task_id))
            release.set()
            result = await pending
            self.assertEqual(result.status, TaskStatus.FAILED)
            self.assertTrue("did not acknowledge" in result.error or "Cancellation became pending before success" in result.error)
            persisted = await store.get(task.task_id)
            self.assertEqual(persisted.status, TaskStatus.FAILED)
            store.close()
        with tempfile.TemporaryDirectory() as directory:
            asyncio.run(run(Path(directory) / "state.db"))

    def test_sqlite_cancellation_request_is_durable_across_reopen(self):
        async def run(path):
            store = SQLiteStateStore(path)
            task = TaskRequest("inventory", "localhost", "test")
            from core.contracts import TaskResult
            await store.create_if_absent(TaskResult(task.task_id, TaskStatus.PENDING))
            await store.save(TaskResult(task.task_id, TaskStatus.RUNNING))
            self.assertTrue(await store.request_cancel(task.task_id))
            store.close()
            reopened = SQLiteStateStore(path)
            self.assertTrue(await reopened.is_cancel_requested(task.task_id))
            reopened.close()
        with tempfile.TemporaryDirectory() as directory:
            asyncio.run(run(Path(directory) / "state.db"))

if __name__ == "__main__":
    unittest.main()
