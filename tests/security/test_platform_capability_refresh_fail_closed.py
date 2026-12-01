import asyncio
import unittest
from datetime import datetime, timedelta, timezone
from threading import RLock
from types import SimpleNamespace

from core.platform.capabilities import PlatformCapabilityGrant, PlatformCapabilitySet
from core.platform.connection import CorePlatformConnection
from core.platform.client import PlatformAPIError


class FakeState:
    def snapshot(self):
        return SimpleNamespace(installation_id="installation-1")


class FakeSession:
    active = False


class PlatformCapabilityRefreshFailClosedTests(unittest.TestCase):
    def test_failed_refresh_clears_previously_cached_grants(self):
        connection = CorePlatformConnection.__new__(CorePlatformConnection)
        connection._lifecycle_lock = RLock()
        connection._active_operations = 0
        connection._lifecycle_generation = 0
        connection._close_requested = False
        connection._owns_state = False
        connection._state = FakeState()
        connection._session = FakeSession()
        connection._platform_unreachable = False
        connection._capability_installation_id = "installation-old"
        grant = PlatformCapabilityGrant(
            grant_id="grant-1",
            agent_id="agent.asset_discovery_agent",
            skill_id="skill.asset_discovery.network_asset_discovery",
            tool_id="code_reader",
            action="tool.execute",
            resource="workspace:read",
            risk_level="read_only",
            approval_required=False,
            limits={},
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
        connection._capabilities = PlatformCapabilitySet((grant,))

        with self.assertRaisesRegex(PlatformAPIError, "connect and activate"):
            asyncio.run(connection.refresh_capabilities())

        self.assertEqual(connection.capabilities.grants, ())
        self.assertIsNone(connection._capability_installation_id)
        self.assertTrue(connection._platform_unreachable)


if __name__ == "__main__":
    unittest.main()
