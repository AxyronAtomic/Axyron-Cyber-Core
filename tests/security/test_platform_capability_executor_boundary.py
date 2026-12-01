import unittest
from datetime import datetime, timedelta, timezone

from core.contracts import AgentManifest
from core.permissions.tool_executor import AuthorizedToolExecutor, ToolInvocation
from core.permissions.tool_registry import ToolManifest, handler_digest
from core.platform.capabilities import PlatformCapabilityGrant, PlatformCapabilitySet


class _AllowAuthorizer:
    def authorize_tool(self, **kwargs):
        from core.policy_engine.decision import PolicyDecision
        if kwargs.get("approval_required") and kwargs.get("approval_id") != "approval-verified-upstream":
            return PolicyDecision(False, "approval-decision-missing")
        return PolicyDecision(True, "allowed")


class PlatformCapabilityExecutorBoundaryTests(unittest.TestCase):
    def test_missing_platform_grant_blocks_before_tool_handler(self):
        calls = []

        def denied_handler(**_kwargs):
            calls.append("executed")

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
                handler_digest=handler_digest(denied_handler),
                input_schema=None,
                output_schema=None,
            ),
            denied_handler,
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

    def test_approval_required_grant_blocks_without_approval_id(self):
        calls = []

        def writer(**_kwargs):
            calls.append("executed")
            return {"ok": True}

        grant = PlatformCapabilityGrant(
            grant_id="grant-approval",
            agent_id="agent.test",
            skill_id="skill.test",
            tool_id="code_writer",
            action="tool.execute",
            resource="file:example:*",
            risk_level="controlled_write",
            approval_required=True,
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
                tool_id="code_writer",
                name="Writer",
                version="1.0.0",
                provenance="test",
                handler_digest=handler_digest(writer),
                input_schema=None,
                output_schema=None,
            ),
            writer,
        )

        with self.assertRaises(PermissionError):
            executor.execute(ToolInvocation(
                agent_id="agent.test",
                agent_manifest=manifest,
                tool_id="code_writer",
                action="tool.execute",
                resource="file:example:config",
                skill_id="skill.test",
                approval_id="forged-or-unknown",
            ))
        self.assertEqual(calls, [])

        result = executor.execute(ToolInvocation(
            agent_id="agent.test",
            agent_manifest=manifest,
            tool_id="code_writer",
            action="tool.execute",
            resource="file:example:config",
            skill_id="skill.test",
            approval_id="approval-verified-upstream",
        ))
        self.assertEqual(result, {"ok": True})
        self.assertEqual(calls, ["executed"])

    def test_matching_platform_grant_allows_tool_after_local_policy(self):
        calls = []

        def allowed_handler(**_kwargs):
            calls.append("executed")
            return {"ok": True}

        grant = PlatformCapabilityGrant(
            grant_id="grant-1",
            agent_id="agent.test",
            skill_id="skill.test",
            tool_id="code_writer",
            action="tool.execute",
            resource="file:example:*",
            risk_level="controlled_write",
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
                tool_id="code_writer",
                name="Writer",
                version="1.0.0",
                provenance="test",
                handler_digest=handler_digest(allowed_handler),
                input_schema=None,
                output_schema=None,
            ),
            allowed_handler,
        )
        result = executor.execute(ToolInvocation(
            agent_id="agent.test",
            agent_manifest=manifest,
            tool_id="code_writer",
            action="tool.execute",
            resource="file:example:host",
            skill_id="skill.test",
        ))
        self.assertEqual(result, {"ok": True})
        self.assertEqual(calls, ["executed"])


if __name__ == "__main__":
    unittest.main()
