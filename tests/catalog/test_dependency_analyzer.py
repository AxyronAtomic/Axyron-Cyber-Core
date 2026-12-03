from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.catalog.tools import h_dependency_analyzer


class DependencyAnalyzerTests(unittest.TestCase):
    def _project(self):
        temp = tempfile.TemporaryDirectory(dir=Path.cwd())
        root = Path(temp.name)
        (root / "pyproject.toml").write_text(
            '[project]\nname = "fixture"\nversion = "1.0.0"\n',
            encoding="utf-8",
        )
        (root / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        self.addCleanup(temp.cleanup)
        return root

    @patch("core.catalog.tools.shutil.which", return_value="/opt/uv/bin/uv")
    @patch("core.catalog.tools.subprocess.run")
    def test_returns_resolved_tree_without_mutating_project(self, run, which):
        root = self._project()
        run.return_value = subprocess.CompletedProcess(
            args=["uv", "tree"], returncode=0,
            stdout="fixture v1.0.0\n└── cryptography v49.0.1\n",
            stderr="",
        )

        result = h_dependency_analyzer({"path": str(root)})

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["resolver"], "astral-uv")
        self.assertTrue(result["lockfile_validated"])
        self.assertTrue(result["read_only"])
        self.assertIn("cryptography", result["dependency_tree"])
        command = run.call_args.args[0]
        self.assertIn("--locked", command)
        self.assertIn("--all-groups", command)
        self.assertNotIn("--all-extras", command)
        self.assertEqual(run.call_args.kwargs["cwd"], str(root))
        self.assertEqual(run.call_args.kwargs["timeout"], 45)

    def test_missing_lockfile_is_partial_and_does_not_resolve(self):
        root = self._project()
        (root / "uv.lock").unlink()

        result = h_dependency_analyzer({"path": str(root)})

        self.assertEqual(result["status"], "partial")
        self.assertEqual(
            result["reason"],
            "uv-lockfile-missing-run-uv-lock-during-install",
        )

    @patch("core.catalog.tools.sys.prefix", "/nonexistent/axyron-core-test-venv")
    @patch("core.catalog.tools.shutil.which", return_value=None)
    def test_missing_uv_is_unavailable(self, _which, _prefix):
        root = self._project()

        result = h_dependency_analyzer({"path": str(root)})

        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["reason"], "uv-executable-not-installed")


if __name__ == "__main__":
    unittest.main()
