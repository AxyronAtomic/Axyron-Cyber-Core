from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from core.agent_runtime.base import AgentExecutionContext
from core.contracts import AgentManifest, TaskRequest, TaskResult, TaskStatus
from core.event_bus.bus import EventBus
from core.identity.models import AuthContext, PrincipalType, SecurityPrincipal
from core.orchestrator.engine import Orchestrator
from core.policy_engine.approval import ApprovalGate
from core.policy_engine.decision import PolicyDecision
from core.state.sqlite_store import SQLiteStateStore


class _Allow:
    async def authorize(self, task, agent_id, **kwargs) -> PolicyDecision:
        return PolicyDecision(True, "test authorization")

    async def revalidate(self, task, agent_id, **kwargs) -> PolicyDecision:
        return PolicyDecision(True, "test revalidation")


class CheckpointResumeTests(unittest.IsolatedAsyncioTestCase):
    async def test_resume_requires_human_approval_and_exposes_verified_checkpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteStateStore(Path(directory) / "state.db")
            original = TaskRequest("inventory", "host-a", "principal-a")
            await store.create_if_absent(TaskResult(original.task_id, TaskStatus.PENDING))
            await store.save(TaskResult(original.task_id, TaskStatus.RUNNING))
            checkpoint = await store.save_checkpoint(original.task_id, {"cursor": 42, "phase": "collect"})
            await store.save(TaskResult(
                original.task_id,
                TaskStatus.FAILED,
                error="Task interrupted before completion; human review required before retry.",
            ))

            resume_task_type = "inventory"
            resume_target = "host-a"
            resume_parameters = {}
            binding = hashlib.sha256(json.dumps({
                "task_id": original.task_id,
                "task_type": resume_task_type,
                "target": resume_target,
                "parameters": resume_parameters,
                "checkpoint_id": checkpoint.checkpoint_id,
                "checkpoint_digest": checkpoint.digest,
            }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
            gate = ApprovalGate(store.approval_store())
            request = gate.request(
                original.task_id,
                "principal-a",
                "task.resume",
                f"checkpoint-resume:{binding}",
                "high",
            )
            self.assertTrue(request.approval_id)
            resumed = TaskRequest(
                resume_task_type,
                resume_target,
                "principal-a",
                parameters=resume_parameters,
                task_id="resume-task-1",
                resume_from_task_id=original.task_id,
                resume_checkpoint_id=checkpoint.checkpoint_id,
                resume_approval_id=request.approval_id,
                resume_approver_id="ops-approver",
            )
            gate.decide(request.approval_id, "admin-1", True, "Resume reviewed and approved.")

            seen = {}

            class ResumeAgent:
                manifest = AgentManifest("resume-agent", "Resume agent", frozenset({"inventory"}))

                async def execute(self, task):
                    raise AssertionError("resume path must use the checkpoint-aware context")

                async def execute_with_context(self, task, context: AgentExecutionContext):
                    seen["checkpoint"] = context.resume_checkpoint
                    return {"cursor": context.resume_checkpoint.payload["cursor"]}

            auth = AuthContext.now(SecurityPrincipal("principal-a", PrincipalType.LOCAL_USER), "test-cred")
            engine = Orchestrator(
                authorizer=_Allow(),
                state=store,
                events=EventBus(),
            )
            engine.register(ResumeAgent())
            result = await engine.submit(resumed, auth_context=auth)

            self.assertEqual(result.status, TaskStatus.SUCCEEDED)
            self.assertEqual(result.output, {"cursor": 42})
            self.assertEqual(seen["checkpoint"].digest, checkpoint.digest)
            self.assertTrue(await store.integrity_check())
            store.close()

    async def test_resume_denies_without_approval_or_with_tampered_checkpoint_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteStateStore(Path(directory) / "state.db")
            original = TaskRequest("inventory", "host-a", "principal-a")
            await store.create_if_absent(TaskResult(original.task_id, TaskStatus.PENDING))
            await store.save(TaskResult(original.task_id, TaskStatus.RUNNING))
            checkpoint = await store.save_checkpoint(original.task_id, {"cursor": 7})
            await store.save(TaskResult(
                original.task_id, TaskStatus.FAILED,
                error="Task interrupted before completion; human review required before retry.",
            ))

            engine = Orchestrator(authorizer=_Allow(), state=store, events=EventBus())

            no_approval = TaskRequest(
                "inventory", "host-a", "principal-a",
                task_id="resume-no-approval",
                resume_from_task_id=original.task_id,
                resume_checkpoint_id=checkpoint.checkpoint_id,
                resume_approval_id="missing",
                resume_approver_id="human-1",
            )
            with self.assertRaises((ValueError, PermissionError)):
                await engine.submit(no_approval)

            forged = TaskRequest(
                "inventory", "other-host", "principal-a",
                task_id="resume-forged",
                resume_from_task_id=original.task_id,
                resume_checkpoint_id=checkpoint.checkpoint_id,
                resume_approval_id="missing",
                resume_approver_id="human-1",
            )
            with self.assertRaises((ValueError, PermissionError)):
                await engine.submit(forged)
            store.close()


if __name__ == "__main__":
    unittest.main()
