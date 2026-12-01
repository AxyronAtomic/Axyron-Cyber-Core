import unittest
from types import SimpleNamespace

from core.permissions.tool_executor import AuthorizedToolExecutor


class FakeCapabilities:
    def __init__(self, grant):
        self.grant = grant
        self.require_calls = 0

    def matching_grant(self, **_kwargs):
        return self.grant

    def require(self, **_kwargs):
        self.require_calls += 1
        return self.grant


def invocation(tool_id="code_reader"):
    return SimpleNamespace(
        agent_id="agent.asset_discovery_agent",
        skill_id="skill.asset_discovery.network_asset_discovery",
        tool_id=tool_id,
        platform_resource="example.invalid",
        resource="example.invalid",
        principal_id="alice",
    )


class ToolExecutorPlatformRiskTests(unittest.TestCase):
    def executor(self, risk_level="read_only", approval_required=False):
        grant = SimpleNamespace(
            risk_level=risk_level,
            approval_required=approval_required,
        )
        capabilities = FakeCapabilities(grant)
        return AuthorizedToolExecutor(
            authorizer=object(),
            platform_capabilities=capabilities,
        ), capabilities

    def test_unknown_tool_risk_is_denied(self):
        executor, _ = self.executor()
        with self.assertRaisesRegex(PermissionError, "unclassified-tool-risk"):
            executor._platform_grant_for(invocation("unregistered_custom_tool"))

    def test_read_only_grant_cannot_authorize_active_external_tool(self):
        executor, _ = self.executor("read_only")
        with self.assertRaisesRegex(PermissionError, "risk-mismatch"):
            executor._platform_grant_for(invocation("shell_executor"))

    def test_proposal_grant_cannot_authorize_mutating_tool(self):
        executor, _ = self.executor("proposal")
        with self.assertRaisesRegex(PermissionError, "risk-mismatch"):
            executor._platform_grant_for(invocation("code_writer"))

    def test_controlled_write_requires_human_approval_for_mutating_tool(self):
        executor, _ = self.executor("controlled_write", False)
        _, approval_required = executor._platform_grant_for(invocation("code_writer"))
        self.assertTrue(approval_required)

    def test_active_external_tool_requires_approval_even_if_grant_omits_it(self):
        executor, _ = self.executor("controlled_write", False)
        _, approval_required = executor._platform_grant_for(invocation("shell_executor"))
        self.assertTrue(approval_required)

    def test_evidence_store_requires_controlled_write_grant(self):
        from core.catalog.tool_policy import tool_risk
        self.assertEqual(tool_risk("evidence_store"), "mutating")
        executor, _ = self.executor("read_only")
        with self.assertRaisesRegex(PermissionError, "risk-mismatch"):
            executor._platform_grant_for(invocation("evidence_store"))
        executor, _ = self.executor("controlled_write", False)
        _, approval_required = executor._platform_grant_for(invocation("evidence_store"))
        self.assertTrue(approval_required)

    def test_invalid_schema_does_not_consume_platform_call_quota(self):
        from core.contracts import AgentManifest
        from core.permissions.tool_executor import ToolInvocation
        from core.policy_engine.decision import PolicyDecision

        grant = SimpleNamespace(risk_level="read_only", approval_required=False)
        capabilities = FakeCapabilities(grant)
        executor = AuthorizedToolExecutor(
            authorizer=SimpleNamespace(
                authorize_tool=lambda **_kwargs: PolicyDecision(True, "allowed")
            ),
            platform_capabilities=capabilities,
        )
        registered = SimpleNamespace(
            manifest=SimpleNamespace(
                input_schema={
                    "type": "object",
                    "required": ["query"],
                    "properties": {"query": {"type": "string"}},
                    "additionalProperties": False,
                },
                output_schema=None,
                version="1.0.0",
                handler_digest="test-digest",
            ),
            handler=lambda **_kwargs: {"status": "ok"},
        )

        class Registry:
            def get(self, _tool_id):
                return registered
            def verify(self, _tool_id):
                return True
            def execute_guarded(self, _tool_id, callback):
                return callback(registered)

        executor._registry = Registry()
        invocation_with_bad_input = ToolInvocation(
            agent_id="agent.asset_discovery_agent",
            agent_manifest=AgentManifest(
                "agent.asset_discovery_agent", "Asset Discovery", frozenset({"scan"}),
            ),
            tool_id="code_reader",
            action="execute",
            resource="example.invalid",
            platform_resource="example.invalid",
            task_id="task-1",
            principal_id="alice",
            skill_id="skill.asset_discovery.network_asset_discovery",
            arguments={"principal_id": "attacker"},
        )
        with self.assertRaisesRegex(ValueError, "tool input schema validation failed"):
            executor.execute(invocation_with_bad_input)
        self.assertEqual(capabilities.require_calls, 0)

    def test_proposal_grant_is_limited_to_read_only_tools(self):
        executor, _ = self.executor("proposal", False)
        grant, approval_required = executor._platform_grant_for(invocation("code_reader"))
        self.assertIsNotNone(grant)
        self.assertFalse(approval_required)


if __name__ == "__main__":
    unittest.main()
