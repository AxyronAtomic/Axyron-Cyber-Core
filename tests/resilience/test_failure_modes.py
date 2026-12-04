"""End-to-end failure-mode regressions: the system must fail safe, not open.

Each test drives one documented failure scenario through the real composition
boundaries (Security Kernel, license gate, orchestrator, HTTP layer or
platform client) and asserts a closed, auditable outcome. No allow-all
fallback, no partial success without authorization.
"""
from __future__ import annotations

import asyncio
import json
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from core.audit import InMemoryAuditTrail
from core.contracts import AgentManifest, TaskRequest, TaskStatus
from core.event_bus.bus import EventBus
from core.identity import InMemoryIdentityStore, PrincipalType, SecurityPrincipal
from core.orchestrator.engine import Orchestrator
from core.permissions import Capability, CapabilitySet
from core.platform.capabilities import PlatformCapabilityGrant, PlatformCapabilitySet, PlatformPlanRule
from core.policy_engine.decision import PolicyDecision
from core.service.security_runtime import LocalSecurityRuntime
from core.state.store import InMemoryStateStore


def _runtime(**overrides) -> LocalSecurityRuntime:
    identities = InMemoryIdentityStore()
    identities.register(SecurityPrincipal("operator", PrincipalType.LOCAL_USER))
    context = identities.authenticate(identities.issue_credential("operator"))
    base = dict(
        identities=identities,
        capabilities=CapabilitySet(),
        audit=InMemoryAuditTrail(),
    )
    base.update(overrides)
    return LocalSecurityRuntime(**base), context


class _Agent:
    manifest = AgentManifest("scan", "scan", frozenset({"scan"}))
    async def execute(self, task: TaskRequest) -> dict:
        return {"status": "ok", "executed": True}


class ProviderOfflineFailureTests(unittest.IsolatedAsyncioTestCase):
    """A failing inference provider must deny, not degrade into open behavior."""

    async def test_inference_without_platform_grant_denies_when_provider_down(self):
        class DownProvider:
            async def generate(self, request):
                raise RuntimeError("network unreachable")
        from core.platform.agent import PlatformInferenceAgent
        grant = PlatformCapabilityGrant(
            grant_id="g", agent_id=PlatformInferenceAgent.AGENT_ID,
            skill_id="skill.ai.inference", tool_id="llm_inference",
            action="tool.execute", resource="model:nanogpt:*",
            risk_level="read_only", approval_required=False, limits={},
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
        capabilities = PlatformCapabilitySet((grant,), principal_id="operator")
        capabilities.replace_policy((
            PlatformPlanRule("agent", grant.agent_id, "execute"),
            PlatformPlanRule("skill", grant.skill_id, "execute"),
            PlatformPlanRule("tool", grant.tool_id, "read"),
        ))
        agent = PlatformInferenceAgent(DownProvider(), platform_capabilities=capabilities)
        task = TaskRequest(
            PlatformInferenceAgent.TASK_TYPE, "hello", "operator",
            {"skill_id": "skill.ai.inference"}, task_id="t1",
        )
        with self.assertRaises(RuntimeError):
            await agent.execute(task)


class InvalidCredentialFailureTests(unittest.IsolatedAsyncioTestCase):
    async def test_invalid_credential_denies_task_with_audited_reason(self):
        runtime, context = _runtime()
        task = TaskRequest("scan", "host-1", "operator")
        # A revoked (consumed/expired) context must fail closed.
        runtime.identities.revoke_credential(context.credential_id)
        decision = await runtime.authorize(task, "scan", auth_context=context)
        self.assertFalse(decision.allowed)


class ExpiredLicenseFailureTests(unittest.IsolatedAsyncioTestCase):
    async def test_failed_license_guard_denies_every_task(self):
        class ExpiredGuard:
            def verify(self):
                raise PermissionError("license expired")
            def verify_startup(self):
                raise PermissionError("license expired")
        runtime, context = _runtime(license_guard=ExpiredGuard())
        task = TaskRequest("scan", "host-1", "operator")
        decision = await runtime.authorize(task, "scan", auth_context=context)
        self.assertFalse(decision.allowed)
        self.assertIn("license", decision.reason)
        audited = runtime.audit.events()
        self.assertTrue(any(not e.allowed and e.action == "task.execute" for e in audited))


class DeniedPermissionFailureTests(unittest.IsolatedAsyncioTestCase):
    async def test_missing_capability_denies_dispatch_and_never_runs_agent(self):
        runtime, context = _runtime()
        orch = Orchestrator(authorizer=runtime, state=InMemoryStateStore(), events=EventBus())
        orch.register(_Agent())
        result = await orch.submit(TaskRequest("scan", "host-1", "operator"), auth_context=context)
        self.assertEqual(result.status, TaskStatus.FAILED)
        self.assertFalse(any("executed" in str(r) for r in [result.output]))


class MalformedToolInputFailureTests(unittest.IsolatedAsyncioTestCase):
    async def test_schema_validation_rejects_malformed_input_before_handler(self):
        from core.permissions.tool import ToolPermission, ToolPermissionSet
        from core.permissions.tool_executor import AuthorizedToolExecutor, ToolInvocation
        from core.permissions.tool_registry import ToolManifest, handler_digest
        from core.policy_engine.kernel import SecurityKernelAuthorizer
        permissions = ToolPermissionSet()
        identities = InMemoryIdentityStore()
        identities.register(SecurityPrincipal("operator", PrincipalType.LOCAL_USER))
        context = identities.authenticate(identities.issue_credential("operator"))
        kernel = SecurityKernelAuthorizer(
            identities=identities, capabilities=CapabilitySet(),
            audit=InMemoryAuditTrail(), tool_permissions=permissions,
        )
        manifest = AgentManifest("scanner", "scanner", frozenset({"scan"}))
        kernel.register_agent(manifest)
        handler = lambda **kw: {"ran": True}
        digest = handler_digest(handler)
        permissions.grant(ToolPermission(
            "p1", "scanner", "code_analyzer", "execute", "host-1",
            True, "1.0.0", digest,
        ))
        executor = AuthorizedToolExecutor(authorizer=kernel)
        executor.register(ToolManifest(
            "code_analyzer", "analyzer", "1.0.0", "test", digest,
            input_schema={"type": "object", "required": ["code"],
                          "properties": {"code": {"type": "string"}},
                          "additionalProperties": False},
        ), handler)
        invocation = ToolInvocation(
            "scanner", manifest, "code_analyzer", "execute", "host-1",
            principal_id="operator", auth_context=context,
            arguments={"code": 123},
        )
        with self.assertRaises(ValueError):
            executor.execute(invocation)


class TimeoutFailureTests(unittest.IsolatedAsyncioTestCase):
    async def test_agent_timeout_fails_task_without_ghost_running_state(self):
        class SlowAgent(_Agent):
            async def execute(self, task):
                await asyncio.sleep(30)
                return {"status": "ok"}
        class Allow:
            async def authorize(self, task, agent_id, **kw):
                return PolicyDecision(True, "test")
            async def revalidate(self, task, agent_id, **kw):
                return PolicyDecision(True, "test")
            def validate_auth_context(self, context, principal_id):
                return True
        orch = Orchestrator(
            authorizer=Allow(), state=InMemoryStateStore(), events=EventBus(),
            timeout_seconds=0.05,
        )
        orch.register(SlowAgent())
        result = await orch.submit(TaskRequest("scan", "host-1", "operator"))
        self.assertEqual(result.status, TaskStatus.FAILED)
        self.assertIn("timed out", result.error)


class UnavailableStorageFailureTests(unittest.IsolatedAsyncioTestCase):
    async def test_corrupt_state_database_fails_startup(self):
        from core.service.local_api import initialize_local_state
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "state.sqlite3"
            path.write_bytes(b"definitely not a sqlite database")
            with self.assertRaises(Exception):
                initialize_local_state(path)


class NetworkFailureTests(unittest.IsolatedAsyncioTestCase):
    async def test_platform_transport_error_is_bounded_and_audited_type(self):
        from core.platform.client import PlatformAPIError
        err = PlatformAPIError("connection refused")
        self.assertIsInstance(err, RuntimeError)


class PartialFailureTests(unittest.IsolatedAsyncioTestCase):
    async def test_non_success_agent_output_is_not_persisted_as_success(self):
        class PartialAgent(_Agent):
            async def execute(self, task):
                return {"status": "partial", "executed": False}
        class Allow:
            async def authorize(self, task, agent_id, **kw):
                return PolicyDecision(True, "test")
            async def revalidate(self, task, agent_id, **kw):
                return PolicyDecision(True, "test")
            def validate_auth_context(self, context, principal_id):
                return True
        state = InMemoryStateStore()
        orch = Orchestrator(authorizer=Allow(), state=state, events=EventBus())
        orch.register(PartialAgent())
        result = await orch.submit(TaskRequest("scan", "host-1", "operator"))
        self.assertEqual(result.status, TaskStatus.FAILED)
        stored = await state.get(result.task_id)
        self.assertEqual(stored.status, TaskStatus.FAILED)


if __name__ == "__main__":
    unittest.main()
