import json, tempfile, unittest
from pathlib import Path
from core.catalog.matrix_report import build_matrix_report, write_matrix_report

class CatalogMatrixReportTests(unittest.TestCase):
    def test_build_matrix_has_80_400_68(self):
        r=build_matrix_report({"domains":{"d":{"agents":[{"agent_id":"a","status":"PASS","error":"secret"}]}},"summary":{"PASS":1,"PARTIAL":0,"FAIL":0}})
        self.assertEqual(r['catalog'], {'agents':80,'skills':400,'tools':68})
        self.assertIsNone(r['smoke']['domains']['d']['agents'][0]['error'])
    def test_write_report(self):
        with tempfile.TemporaryDirectory() as d:
            p=write_matrix_report(Path(d)/'m.json')
            r=json.loads(p.read_text())
            self.assertEqual(len(r['tools']),68)

if __name__=='__main__': unittest.main()
