import unittest
from core.permissions.tool import ToolPermission

class ToolPermissionResourceMatchingTests(unittest.TestCase):
    def test_scoped_prefix_match(self):
        p=ToolPermission('p','a','code_writer','execute','tool:code_writer:approved:*',True,'1','d')
        self.assertTrue(p.allows('a','code_writer','execute','tool:code_writer:approved:task-1','1','d'))
        self.assertFalse(p.allows('a','code_writer','execute','tool:code_writer:other:task-1','1','d'))
    def test_wildcard_still_allowed_for_readonly_compat(self):
        p=ToolPermission('p','a','code_reader','execute','*',True)
        self.assertTrue(p.allows('a','code_reader','execute','anything'))

if __name__=='__main__': unittest.main()
