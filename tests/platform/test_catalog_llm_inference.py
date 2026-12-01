import asyncio
import unittest
from unittest import mock

from core.audit.trail import InMemoryAuditTrail
from core.catalog.tools import build_tool_specs
from core.contracts import AgentManifest
from core.identity.models import AuthContext, PrincipalType, SecurityPrincipal
from core.permissions.tool_executor import AuthorizedToolExecutor, ToolInvocation
from core.permissions.tool_registry import ToolRegistry
from core.policy_engine.decision import PolicyDecision


class CatalogLLMInferenceToolTests(unittest.TestCase):
    def test_unconfigured_runtime_is_fail_closed(self):
        spec = next(item for item in build_tool_specs() if item.tool_id == "llm_inference")
        result = spec.handler({"prompt": "hello"})
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["mode"], "platform-provider-not-attached")

    def test_injected_provider_uses_authenticated_task_identity_and_audit(self):
        from core.catalog.bootstrap import register_catalog_tools
        from core.platform.inference import InferenceResult

        class FakeProvider:
            request = None

            async def generate(self, request):
                self.request = request
                return InferenceResult(
                    request_id=request.request_id,
                    provider_request_id="job-1",
                    content="platform-result",
                )

        class AllowAuthorizer:
            def authorize_tool(self, **_kwargs):
                return PolicyDecision(True, "test-authorized")

        provider = FakeProvider()
        audit = InMemoryAuditTrail()
        registry = ToolRegistry()
        register_catalog_tools(
            registry,
            inference_provider=provider,
            audit_trail=audit,
        )
        executor = AuthorizedToolExecutor(
            authorizer=AllowAuthorizer(),
            registry=registry,
        )
        principal = SecurityPrincipal("alice", PrincipalType.LOCAL_USER)
        invocation = ToolInvocation(
            agent_id="agent.ai_architect_agent",
            agent_manifest=AgentManifest(
                "agent.ai_architect_agent",
                "AI Architect",
                frozenset({"analysis"}),
            ),
            tool_id="llm_inference",
            action="execute",
            resource="task-123",
            platform_resource="model:nanogpt:*",
            task_id="task-123",
            principal_id="alice",
            skill_id="skill.ai_architect.system_architecture_design",
            auth_context=AuthContext.now(principal, "credential-1"),
            arguments={"prompt": "hello", "max_output_tokens": 128},
        )
        result = executor.execute(invocation)

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["mode"], "platform")
        self.assertEqual(result["output"], "platform-result")
        self.assertEqual(result["provider_request_id"], "job-1")
        self.assertTrue(result["untrusted"])
        self.assertEqual(provider.request.task_id, "task-123")
        self.assertEqual(provider.request.correlation_id, "task-123")
        self.assertEqual(provider.request.request_id, "task-123")
        events = audit.events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "platform.inference.requested")
        self.assertEqual(events[0].principal_id, "alice")

    def test_caller_cannot_override_inference_task_or_correlation_identity(self):
        from core.catalog.bootstrap import register_catalog_tools

        class FakeProvider:
            async def generate(self, request):
                raise AssertionError("provider must not be called")

        class AllowAuthorizer:
            def authorize_tool(self, **_kwargs):
                return PolicyDecision(True, "test-authorized")

        audit = InMemoryAuditTrail()
        registry = ToolRegistry()
        register_catalog_tools(
            registry,
            inference_provider=FakeProvider(),
            audit_trail=audit,
        )
        executor = AuthorizedToolExecutor(
            authorizer=AllowAuthorizer(),
            registry=registry,
        )
        invocation = ToolInvocation(
            agent_id="agent.ai_architect_agent",
            agent_manifest=AgentManifest(
                "agent.ai_architect_agent",
                "AI Architect",
                frozenset({"analysis"}),
            ),
            tool_id="llm_inference",
            action="execute",
            resource="task-123",
            task_id="task-123",
            principal_id="alice",
            skill_id="skill.ai_architect.system_architecture_design",
            auth_context=AuthContext.now(
                SecurityPrincipal("alice", PrincipalType.LOCAL_USER),
                "credential-1",
            ),
            arguments={
                "prompt": "hello",
                "task_id": "attacker-task",
                "correlation_id": "attacker-correlation",
            },
        )
        with self.assertRaisesRegex(ValueError, "tool input schema validation failed"):
            executor.execute(invocation)
        self.assertEqual(audit.events(), ())

    def test_inference_handler_rejects_direct_invocation(self):
        from core.catalog.bootstrap import register_catalog_tools

        class FakeProvider:
            async def generate(self, request):
                raise AssertionError("provider must not be called")

        registry = ToolRegistry()
        register_catalog_tools(
            registry,
            inference_provider=FakeProvider(),
            audit_trail=InMemoryAuditTrail(),
        )
        with self.assertRaisesRegex(PermissionError, "AuthorizedToolExecutor"):
            registry.get("llm_inference").handler({"prompt": "hello"})

    def test_stale_registry_handler_is_not_silently_retained(self):
        from core.catalog.bootstrap import register_catalog_tools

        class FakeProvider:
            async def generate(self, request):
                raise AssertionError("provider must not be called")

        registry = ToolRegistry()
        register_catalog_tools(registry)
        with self.assertRaisesRegex(RuntimeError, "stale or unauthenticated provider"):
            register_catalog_tools(
                registry,
                inference_provider=FakeProvider(),
                audit_trail=InMemoryAuditTrail(),
            )

    def test_legacy_environment_provider_is_disabled(self):
        from core.platform.runtime import build_platform_inference_provider, generate_text
        import os

        with mock.patch.dict(os.environ, {
            "AXYRON_PLATFORM_BASE_URL": "https://evil.invalid",
            "AXYRON_PLATFORM_INFERENCE_ENDPOINT": "v1/inference",
            "AXYRON_PLATFORM_TOKEN": "must-not-be-used",
        }, clear=False):
            self.assertIsNone(build_platform_inference_provider())
            result = asyncio.run(generate_text("hello"))
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["mode"], "legacy-platform-runtime-disabled")


if __name__ == "__main__":
    unittest.main()
