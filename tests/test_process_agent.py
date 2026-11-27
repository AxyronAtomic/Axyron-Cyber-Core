from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path

from core.agent_runtime.process_agent import ProcessCommandFailed, RestrictedProcessAgent
from core.agent_runtime.process_sandbox import ProcessLimits, RestrictedProcessRunner
from core.contracts import TaskRequest, TaskStatus
from core.event_bus.bus import EventBus
from core.orchestrator.engine import Orchestrator
from core.policy_engine.decision import DenyAllAuthorizer, PolicyDecision
from core.state.sqlite_store import SQLiteStateStore
from core.state.store import InMemoryStateStore


class _Allow:
    async def authorize(self, task, agent_id, **kwargs):
        return PolicyDecision(True, "test authorization")

    async def revalidate(self, task, agent_id, **kwargs):
        return PolicyDecision(True, "test authorization")


@unittest.skipUnless(sys.platform == "linux", "restricted process runner requires Linux")
class RestrictedProcessAgentTests(unittest.TestCase):
    def _runner(self, command, **kwargs):
        return RestrictedProcessRunner(
            allowed_commands=frozenset({tuple(command)}),
            limits=ProcessLimits(wall_time_seconds=5),
            **kwargs,
        )

    def test_task_input_cannot_override_fixed_command(self):
        async def run():
            command = (sys.executable, "-c", "print('fixed-command')")
            agent = RestrictedProcessAgent(
                runner=self._runner(command),
                commands_by_task_type={"inventory": command},
            )
            engine = Orchestrator(
                authorizer=_Allow(), state=InMemoryStateStore(), events=EventBus()
            )
            engine.register(agent)
            task = TaskRequest(
                "inventory", "untrusted-target", "local-user",
                parameters={"argv": ["/bin/sh", "-c", "echo injected"]},
            )
            result = await engine.submit(task)
            self.assertEqual(result.status, TaskStatus.SUCCEEDED)
            self.assertEqual(result.output["stdout"].strip(), "fixed-command")
            self.assertEqual(agent.manifest.retry_safe, False)
        asyncio.run(run())

    def test_denied_task_never_launches_process(self):
        async def run():
            command = (sys.executable, "-c", "print('should-not-run')")
            agent = RestrictedProcessAgent(
                runner=self._runner(command),
                commands_by_task_type={"inventory": command},
            )
            engine = Orchestrator(
                authorizer=DenyAllAuthorizer(), state=InMemoryStateStore(), events=EventBus()
            )
            engine.register(agent)
            result = await engine.submit(TaskRequest("inventory", "localhost", "local-user"))
            self.assertEqual(result.status, TaskStatus.FAILED)
            self.assertTrue("denied" in result.error.lower() or "deny" in result.error.lower())
        asyncio.run(run())

    def test_nonzero_exit_fails_task(self):
        async def run():
            command = (sys.executable, "-c", "raise SystemExit(7)")
            agent = RestrictedProcessAgent(
                runner=self._runner(command),
                commands_by_task_type={"inventory": command},
            )
            engine = Orchestrator(
                authorizer=_Allow(), state=InMemoryStateStore(), events=EventBus()
            )
            engine.register(agent)
            result = await engine.submit(TaskRequest("inventory", "localhost", "local-user"))
            self.assertEqual(result.status, TaskStatus.FAILED)
            self.assertIn("ProcessCommandFailed", result.error)
        asyncio.run(run())

    def test_durable_cancellation_stops_configured_process(self):
        async def run(path):
            command = (sys.executable, "-c", "import time; time.sleep(20)")
            runner = RestrictedProcessRunner(
                allowed_commands=frozenset({command}),
                limits=ProcessLimits(wall_time_seconds=10),
            )
            agent = RestrictedProcessAgent(
                runner=runner, commands_by_task_type={"inventory": command}
            )
            store = SQLiteStateStore(path)
            entered = asyncio.Event()
            class ObservedAgent(RestrictedProcessAgent):
                async def execute_with_context(self, task, context):
                    entered.set()
                    return await super().execute_with_context(task, context)
            observed = ObservedAgent(
                runner=runner, commands_by_task_type={"inventory": command}
            )
            engine = Orchestrator(authorizer=_Allow(), state=store, events=EventBus())
            engine.register(observed)
            pending = asyncio.create_task(
                engine.submit(TaskRequest("inventory", "localhost", "local-user"))
            )
            await entered.wait()
            task_id = (await store.list_by_status(TaskStatus.RUNNING))[0].task_id
            self.assertTrue(await engine.cancel_task(task_id))
            result = await pending
            self.assertEqual(result.status, TaskStatus.CANCELLED)
            store.close()
        with tempfile.TemporaryDirectory() as directory:
            asyncio.run(run(Path(directory) / "state.db"))

    def test_adapter_requires_fixed_nonempty_commands(self):
        command = (sys.executable, "-c", "pass")
        with self.assertRaises(ValueError):
            RestrictedProcessAgent(
                runner=self._runner(command), commands_by_task_type={}
            )
        with self.assertRaises(ValueError):
            RestrictedProcessAgent(
                runner=self._runner(command), commands_by_task_type={"inventory": ()}
            )


if __name__ == "__main__":
    unittest.main()
