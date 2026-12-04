import unittest
from datetime import datetime, timedelta, timezone

from core.platform.capabilities import PlatformCapabilityGrant, PlatformCapabilitySet, PlatformPlanRule


class PlatformCapabilityTests(unittest.TestCase):
    def setUp(self):
        self.grant = PlatformCapabilityGrant(
            grant_id="g1",
            agent_id="agent.asset_discovery_agent",
            skill_id="skill.asset_discovery.network_asset_discovery",
            tool_id="asset_discovery",
            action="tool.execute",
            resource="asset:example.com:*",
            risk_level="controlled_write",
            approval_required=False,
            limits={"maxTargets": 1},
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        )
        self.capabilities = PlatformCapabilitySet((self.grant,), principal_id="principal-1")
        self.capabilities.replace_policy((
            PlatformPlanRule("agent", self.grant.agent_id, "execute"),
            PlatformPlanRule("skill", self.grant.skill_id, "execute"),
            PlatformPlanRule("tool", self.grant.tool_id, "controlled"),
        ))

    def test_exact_agent_skill_tool_scope_is_required(self):
        self.assertTrue(self.capabilities.allows(
            agent_id=self.grant.agent_id,
            skill_id=self.grant.skill_id,
            tool_id=self.grant.tool_id,
            action="tool.execute",
            resource="asset:example.com:host",
            principal_id="principal-1",
        ))
        self.assertFalse(self.capabilities.allows(
            agent_id="agent.other",
            skill_id=self.grant.skill_id,
            tool_id=self.grant.tool_id,
            action="tool.execute",
            resource="asset:example.com:host",
            principal_id="principal-1",
        ))
        self.assertFalse(self.capabilities.allows(
            agent_id=self.grant.agent_id,
            skill_id="skill.other",
            tool_id=self.grant.tool_id,
            action="tool.execute",
            resource="asset:example.com:host",
            principal_id="principal-1",
        ))
        self.assertFalse(self.capabilities.allows(
            agent_id=self.grant.agent_id,
            skill_id=self.grant.skill_id,
            tool_id="shell_executor",
            action="tool.execute",
            resource="asset:example.com:host",
            principal_id="principal-1",
        ))

    def test_expired_grant_denies(self):
        expired = PlatformCapabilityGrant(
            grant_id="g2",
            agent_id=self.grant.agent_id,
            skill_id=self.grant.skill_id,
            tool_id=self.grant.tool_id,
            action="tool.execute",
            resource="asset:example.com:*",
            risk_level="read_only",
            approval_required=False,
            limits={},
            expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
        )
        capabilities = PlatformCapabilitySet((expired,), principal_id="principal-1")
        capabilities.replace_policy((
            PlatformPlanRule("agent", expired.agent_id, "execute"),
            PlatformPlanRule("skill", expired.skill_id, "execute"),
            PlatformPlanRule("tool", expired.tool_id, "controlled"),
        ))
        self.assertFalse(capabilities.allows(
            agent_id=self.grant.agent_id,
            skill_id=self.grant.skill_id,
            tool_id=self.grant.tool_id,
            action="tool.execute",
            resource="asset:example.com:host",
            principal_id="principal-1",
        ))

    def test_max_calls_limit_is_fail_closed(self):
        limited = PlatformCapabilityGrant(
            grant_id="g-limit",
            agent_id=self.grant.agent_id,
            skill_id=self.grant.skill_id,
            tool_id=self.grant.tool_id,
            action="tool.execute",
            resource="asset:example.com:*",
            risk_level="controlled_write",
            approval_required=False,
            limits={"max_calls": 1},
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        )
        capabilities = PlatformCapabilitySet((limited,), principal_id="principal-1")
        capabilities.replace_policy((
            PlatformPlanRule("agent", limited.agent_id, "execute"),
            PlatformPlanRule("skill", limited.skill_id, "execute"),
            PlatformPlanRule("tool", limited.tool_id, "controlled"),
        ))
        capabilities.require(
            agent_id=limited.agent_id,
            skill_id=limited.skill_id,
            tool_id=limited.tool_id,
            action="tool.execute",
            resource="asset:example.com:host",
            principal_id="principal-1",
        )
        with self.assertRaises(PermissionError):
            capabilities.require(
                agent_id=limited.agent_id,
                skill_id=limited.skill_id,
                tool_id=limited.tool_id,
                action="tool.execute",
                resource="asset:example.com:host",
            )

    def test_replacing_snapshot_with_revoked_empty_state_denies(self):
        grant = self.grant
        capabilities = PlatformCapabilitySet((grant,), principal_id="principal-1")
        capabilities.replace_policy((
            PlatformPlanRule("agent", grant.agent_id, "execute"),
            PlatformPlanRule("skill", grant.skill_id, "execute"),
            PlatformPlanRule("tool", grant.tool_id, "controlled"),
        ))
        capabilities.require(
            agent_id=grant.agent_id,
            skill_id=grant.skill_id,
            tool_id=grant.tool_id,
            action=grant.action,
            resource="asset:example.com:host",
            principal_id="principal-1",
        )
        capabilities.replace(())
        with self.assertRaises(PermissionError):
            capabilities.require(
                agent_id=grant.agent_id,
                skill_id=grant.skill_id,
                tool_id=grant.tool_id,
                action=grant.action,
                resource="asset:example.com:host",
            )

    def test_empty_snapshot_denies_by_default(self):
        empty = PlatformCapabilitySet()
        self.assertFalse(empty.allows(
            agent_id=self.grant.agent_id,
            skill_id=self.grant.skill_id,
            tool_id=self.grant.tool_id,
            action="tool.execute",
            resource="asset:example.com:host",
            principal_id="principal-1",
        ))
        with self.assertRaises(PermissionError):
            empty.require(
                agent_id=self.grant.agent_id,
                skill_id=self.grant.skill_id,
                tool_id=self.grant.tool_id,
                action="tool.execute",
                resource="asset:example.com:host",
            )


if __name__ == "__main__":
    unittest.main()
