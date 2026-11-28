import tempfile, unittest
from pathlib import Path
from core.permissions import ToolPermission, SQLiteToolPermissionStore

class SQLiteToolPermissionStoreTests(unittest.TestCase):
    def test_grant_allows_and_revoke(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"tool.sqlite3"
            s=SQLiteToolPermissionStore(p)
            s.grant(ToolPermission('p1','agent.a','tool.x','execute','*',True,'1.0.0','d'))
            self.assertTrue(s.allows('agent.a','tool.x','execute','res','1.0.0','d'))
            s.revoke('p1')
            self.assertFalse(s.allows('agent.a','tool.x','execute','res','1.0.0','d'))
            self.assertTrue(s.integrity_check())
            s.close()
            s2=SQLiteToolPermissionStore(p)
            self.assertFalse(s2.allows('agent.a','tool.x','execute','res','1.0.0','d'))
            s2.close()

if __name__=='__main__': unittest.main()
