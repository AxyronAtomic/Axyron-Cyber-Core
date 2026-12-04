import tempfile, unittest
from pathlib import Path
from core.service.uninstall import UninstallPlan


class UninstallTests(unittest.TestCase):
    def test_preserve(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"state"; p.mkdir(); (p/"x").write_text("1")
            r = UninstallPlan(preserve_data=True, targets=(p,)).execute()
            self.assertTrue(p.exists())
            self.assertEqual(r["removed"], [])

    def test_erase(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"state"; p.mkdir(); (p/"x").write_text("1")
            r = UninstallPlan(preserve_data=False, targets=(p,), managed_root=Path(d)).execute()
            self.assertFalse(p.exists())
            self.assertEqual(len(r["removed"]), 1)


if __name__ == "__main__":
    unittest.main()
