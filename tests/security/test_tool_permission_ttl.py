import unittest
from datetime import datetime, timedelta, timezone
from core.permissions.tool import ToolPermission

class ToolPermissionTTLTests(unittest.TestCase):
    def test_expires_at(self):
        now=datetime.now(timezone.utc)
        p=ToolPermission('p','a','code_writer','execute','tool:code_writer:approved:*',True,'1','d',expires_at=(now+timedelta(seconds=5)).isoformat())
        self.assertTrue(p.allows('a','code_writer','execute','tool:code_writer:approved:task', '1','d', now=now))
        self.assertFalse(p.allows('a','code_writer','execute','tool:code_writer:approved:task', '1','d', now=now+timedelta(seconds=10)))

if __name__=='__main__': unittest.main()
