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
            # permissions are version/digest pinned; allows() enforces pin if provided on permission
            import sqlite3
            row=sqlite3.connect(tool).execute("select tool_version,tool_digest from tool_permissions where tool_id='llm_inference'").fetchone()
            self.assertTrue(ts.allows('agent.ai_architect_agent','llm_inference','execute','any',row[0],row[1]))
            ts.close()

    def test_unknown_agent_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                provision_catalog_access(principal_id='alice', agent_ids=['agent.nope'], capability_db=Path(d)/'c', tool_permission_db=Path(d)/'t', audit_db=Path(d)/'a')

if __name__=='__main__': unittest.main()
