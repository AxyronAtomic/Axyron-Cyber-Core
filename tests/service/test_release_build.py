import os, subprocess, sys, unittest
from pathlib import Path


class ReleaseBuildTests(unittest.TestCase):
    def test_build_release_script_exists(self):
        p = Path(__file__).resolve().parents[2] / "scripts/release/build_release.sh"
        self.assertTrue(p.exists())
        self.assertTrue(os.access(p, os.X_OK))

    def test_release_docs_exist(self):
        p = Path(__file__).resolve().parents[2] / "docs/RELEASE.md"
        self.assertIn("Signing (required for production", p.read_text())


if __name__ == "__main__":
    unittest.main()
