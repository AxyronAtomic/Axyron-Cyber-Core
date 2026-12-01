import tempfile, unittest
from pathlib import Path
from core.permissions.sqlite_store import SQLiteCapabilityStore
from core.permissions.sqlite_tool_store import SQLiteToolPermissionStore
from core.catalog.provision import provision_catalog_access

class CatalogProvisionTests(unittest.TestCase):
    def test_provision_grants_scoped_caps_and_tool_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            cap=Path(d)/'cap.sqlite3'; tool=Path(d)/'tool.sqlite3'; audit=Path(d)/'audit.sqlite3'
            r=provision_catalog_access(principal_id='alice', agent_ids=['agent.ai_architect_agent'], capability_db=cap, tool_permission_db=tool, audit_db=audit)
            self.assertEqual(r.agent_ids, ('agent.ai_architect_agent',))
            self.assertEqual(len(r.capability_ids),1)
            self.assertEqual(len(r.tool_permission_ids),8)
            cs=SQLiteCapabilityStore(cap)
            self.assertTrue(cs.allows('alice','task.execute','task:agent.execute.agent.ai_architect_agent:xyz', agent_id='agent.ai_architect_agent'))
            cs.close()
            ts=SQLiteToolPermissionStore(tool)
            import sqlite3
            row=sqlite3.connect(tool).execute("select tool_version,tool_digest,resource from tool_permissions where tool_id='llm_inference' and agent_id='agent.ai_architect_agent'").fetchone()
            self.assertTrue(ts.allows('agent.ai_architect_agent','llm_inference','execute','*',row[0],row[1]))
            self.assertEqual(row[2],'*')
            ts.close()

    def test_active_tool_permission_matches_approved_target_namespace_only(self):
        with tempfile.TemporaryDirectory() as d:
            tool_db = Path(d) / "tool.sqlite3"
            result = provision_catalog_access(
                principal_id="alice",
                agent_ids=["agent.asset_discovery_agent"],
                capability_db=Path(d) / "cap.sqlite3",
                tool_permission_db=tool_db,
                audit_db=Path(d) / "audit.sqlite3",
            )
            self.assertEqual(result.agent_ids, ("agent.asset_discovery_agent",))
            permissions = SQLiteToolPermissionStore(tool_db)
            import sqlite3
            row = sqlite3.connect(tool_db).execute(
                "select tool_version,tool_digest from tool_permissions "
                "where tool_id='asset_discovery' and agent_id='agent.asset_discovery_agent'"
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertTrue(permissions.allows(
                "agent.asset_discovery_agent", "asset_discovery", "execute",
                "tool:asset_discovery:approved:example.com", row[0], row[1],
            ))
            self.assertFalse(permissions.allows(
                "agent.asset_discovery_agent", "asset_discovery", "execute",
                "tool:asset_discovery:example.com", row[0], row[1],
            ))
            permissions.close()

    def test_unknown_agent_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                provision_catalog_access(principal_id='alice', agent_ids=['agent.nope'], capability_db=Path(d)/'c', tool_permission_db=Path(d)/'t', audit_db=Path(d)/'a')

if __name__=='__main__': unittest.main()
