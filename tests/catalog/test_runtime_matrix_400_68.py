import unittest
from core.catalog.runtime_matrix import build_runtime_matrix

class RuntimeMatrix40068Tests(unittest.TestCase):
    def test_all_skills_and_tools_have_evidence(self):
        r=build_runtime_matrix()
        self.assertEqual(r['summary']['skills']['total'],400)
        self.assertEqual(r['summary']['tools']['total'],68)
        self.assertEqual(r['summary']['skills']['FAIL'],0)
        self.assertEqual(r['summary']['tools']['FAIL'],0)

if __name__=='__main__': unittest.main()
