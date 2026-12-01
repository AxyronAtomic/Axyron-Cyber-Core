import unittest
from datetime import datetime, timedelta, timezone

from core.contracts import AgentManifest
from core.permissions.tool_executor import AuthorizedToolExecutor, ToolInvocation
from core.platform.capabilities import PlatformCapabilityGrant, PlatformCapabilitySet
from core.permissions.tool_registry import ToolManifest, handler_digest


class _AllowAuthorizer:
    def authorize_tool(self, **_kwargs):
        from core.policy_engine.decision import PolicyDecision
        return PolicyDecision(True, "allowed")


class PlatformCapabilityExecutorBoundaryTests(unittest.TestCase):
    def test_missing_platform_grant_blocks_before_tool_handler(self):
        calls = []
        executor = AuthorizedToolExecutor(
            authorizer=_AllowAuthorizer(),
            platform_capabilities=PlatformCapabilitySet(),
        )
        manifest = AgentManifest(
            agent_id="agent.test",
            name="Test",
            supported_task_types=frozenset({"tool.invoke"}),
        )
        executor.register(
            ToolManifest(
                tool_id="restricted_tool",
                name="Restricted",
                version="1.0.0",
                provenance="test",
                handler_digest=handler_digest(lambda **_kwargs: None),
                input_schema=None,
                output_schema=None,
            ),
            lambda **_kwargs: calls.append("executed"),
        )

        with self.assertRaises(PermissionError):
            executor.execute(ToolInvocation(
                agent_id="agent.test",
                agent_manifest=manifest,
                tool_id="restricted_tool",
                action="tool.execute",
                resource="asset:example:host",
                skill_id="skill.test",
            ))
        self.assertEqual(calls, [])

    def test_matching_platform_grant_allows_tool_after_local_policy(self):
        calls = []
        grant = PlatformCapabilityGrant(
            grant_id="grant-1",
            agent_id="agent.test",
            skill_id="skill.test",
            tool_id="restricted_tool",
            action="tool.execute",
            resource="asset:example:*",
            risk_level="read_only",
            approval_required=False,
            limits={},
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
        executor = AuthorizedToolExecutor(
            authorizer=_AllowAuthorizer(),
            platform_capabilities=PlatformCapabilitySet((grant,)),
        )
        manifest = AgentManifest(
            agent_id="agent.test",
            name="Test",
            supported_task_types=frozenset({"tool.invoke"}),
        )
        executor.register(
            ToolManifest(
                tool_id="restricted_tool",
                name="Restricted",
                version="1.0.0",
                provenance="test",
                handler_digest="",
                input_schema=None,
                output_schema=None,
            ),
            lambda **_kwargs: calls.append("executed") or {"ok": True},
        )
        result = executor.execute(ToolInvocation(
            agent_id="agent.test",
            agent_manifest=manifest,
            tool_id="restricted_tool",
            action="tool.execute",
            resource="asset:example:host",
            skill_id="skill.test",
        ))
        self.assertEqual(result, {"ok": True})
        self.assertEqual(calls, ["executed"])


if __name__ == "__main__":
    unittest.main()
