import unittest
from datetime import datetime, timedelta, timezone

from core.contracts import AgentManifest
from core.permissions.tool_executor import AuthorizedToolExecutor, ToolInvocation
from core.permissions.tool_registry import ToolManifest, handler_digest
from core.platform.capabilities import PlatformCapabilityGrant, PlatformCapabilitySet, PlatformPlanRule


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
        capabilities = PlatformCapabilitySet((grant,), principal_id="alice")
        capabilities.replace_policy((
            PlatformPlanRule("agent", grant.agent_id, "execute"),
            PlatformPlanRule("skill", grant.skill_id, "execute"),
            PlatformPlanRule("tool", grant.tool_id, "controlled"),
        ))
        executor = AuthorizedToolExecutor(
            authorizer=_AllowAuthorizer(),
            platform_capabilities=capabilities,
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
                principal_id="alice",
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
            principal_id="alice",
        ))
        self.assertEqual(result, {"ok": True})
        self.assertEqual(calls, ["executed"])

    def test_real_approval_gate_rejects_unknown_id_and_accepts_single_use(self):
        from core.policy_engine.approval import ApprovalGate
        from core.policy_engine.approval_store_impl import InMemoryApprovalStore
        from core.identity import AuthContext, InMemoryIdentityStore, PrincipalType, SecurityPrincipal
        from core.permissions import Capability, CapabilitySet, ToolPermission, ToolPermissionSet
        from core.policy_engine.kernel import SecurityKernelAuthorizer
        from core.agent_runtime.trust import AgentTrustRecord, InMemoryAgentTrustRegistry, manifest_digest

        identities = InMemoryIdentityStore()
        identities.register(SecurityPrincipal("alice", PrincipalType.LOCAL_USER))
        identities.register(SecurityPrincipal("admin", PrincipalType.LOCAL_USER))
        caps = CapabilitySet()
        caps.grant(Capability(
            "approve", "admin", "task.approve", "tool:code_writer:file:example:*"
        ))
        tool_permissions = ToolPermissionSet()
        tool_permissions.grant(ToolPermission(
            "tool-perm", "agent.test", "code_writer", "execute", "file:example:config"
        ))
        audit = __import__("core.audit", fromlist=["InMemoryAuditTrail"]).InMemoryAuditTrail()
        trust = InMemoryAgentTrustRegistry()
        manifest = AgentManifest(
            "agent.test", "Test", frozenset({"tool.invoke"})
        )
        trust.register(AgentTrustRecord(
            "agent.test", manifest_digest(manifest), "test"
        ))
        gate = ApprovalGate(InMemoryApprovalStore())
        authorizer = SecurityKernelAuthorizer(
            identities=identities,
            capabilities=caps,
            audit=audit,
            approvals=gate,
            agent_trust=trust,
            tool_permissions=tool_permissions,
        )

        calls = []
        def writer(**_kwargs):
            calls.append("executed")
            return {"ok": True}

        real_grant = PlatformCapabilityGrant(
            grant_id="grant-real-approval",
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
        capabilities = PlatformCapabilitySet((real_grant,), principal_id="alice")
        capabilities.replace_policy((
            PlatformPlanRule("agent", real_grant.agent_id, "execute"),
            PlatformPlanRule("skill", real_grant.skill_id, "execute"),
            PlatformPlanRule("tool", real_grant.tool_id, "controlled"),
        ))
        executor = AuthorizedToolExecutor(
            authorizer=authorizer,
            platform_capabilities=capabilities,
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
        ctx = identities.authenticate(identities.issue_credential("alice"))
        base = ToolInvocation(
            agent_id="agent.test",
            agent_manifest=manifest,
            tool_id="code_writer",
            action="execute",
            resource="file:example:config",
            task_id="tool-approval-task",
            principal_id="alice",
            skill_id="skill.test",
            auth_context=ctx,
        )

        with self.assertRaisesRegex(PermissionError, "Human approval required:"):
            executor.execute(base)
        self.assertEqual(calls, [])

        with self.assertRaisesRegex(PermissionError, "approval-decision-missing"):
            executor.execute(ToolInvocation(
                agent_id=base.agent_id,
                agent_manifest=base.agent_manifest,
                tool_id=base.tool_id,
                action=base.action,
                resource=base.resource,
                task_id=base.task_id,
                principal_id=base.principal_id,
                skill_id=base.skill_id,
                approval_id="unknown-approval",
                auth_context=ctx,
            ))

        pending = authorizer._approvals.find_pending(
            task_id=base.task_id,
            principal_id="alice",
            action="tool.execute",
            resource="tool:code_writer:file:example:config",
        )
        self.assertIsNotNone(pending)
        authorizer._approvals.decide(pending.approval_id, "admin", True, "approved exact tool scope")

        approved = ToolInvocation(
            agent_id=base.agent_id,
            agent_manifest=base.agent_manifest,
            tool_id=base.tool_id,
            action=base.action,
            resource=base.resource,
            task_id=base.task_id,
            principal_id=base.principal_id,
            skill_id=base.skill_id,
            approval_id=pending.approval_id,
            auth_context=ctx,
        )
        self.assertEqual(executor.execute(approved), {"ok": True})
        self.assertEqual(calls, ["executed"])

        with self.assertRaisesRegex(PermissionError, "approval-decision-missing|approval denied"):
            executor.execute(approved)

    def test_matching_platform_grant_allows_tool_after_local_policy(self):
        calls = []

        def allowed_handler(**_kwargs):
            calls.append("executed")
            return {"ok": True}

        # A read-only tool keeps local policy from demanding a human approval;
        # mutating/active-external tools always require one on top of grants.
        grant = PlatformCapabilityGrant(
            grant_id="grant-1",
            agent_id="agent.test",
            skill_id="skill.test",
            tool_id="code_reader",
            action="tool.execute",
            resource="file:example:*",
            risk_level="read_only",
            approval_required=False,
            limits={},
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
        capabilities = PlatformCapabilitySet((grant,), principal_id="alice")
        capabilities.replace_policy((
            PlatformPlanRule("agent", grant.agent_id, "execute"),
            PlatformPlanRule("skill", grant.skill_id, "execute"),
            PlatformPlanRule("tool", grant.tool_id, "read"),
        ))
        executor = AuthorizedToolExecutor(
            authorizer=_AllowAuthorizer(),
            platform_capabilities=capabilities,
        )
        manifest = AgentManifest(
            agent_id="agent.test",
            name="Test",
            supported_task_types=frozenset({"tool.invoke"}),
        )
        executor.register(
            ToolManifest(
                tool_id="code_reader",
                name="Reader",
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
            tool_id="code_reader",
            action="tool.execute",
            resource="file:example:host",
            skill_id="skill.test",
            principal_id="alice",
        ))
        self.assertEqual(result, {"ok": True})
        self.assertEqual(calls, ["executed"])


if __name__ == "__main__":
    unittest.main()
