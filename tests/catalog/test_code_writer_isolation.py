from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from core.catalog.tools import build_tool_specs
from core.catalog.tool_policy import tool_risk


class CodeWriterIsolationTests(unittest.TestCase):
    def setUp(self):
        self.original_cwd = Path.cwd()
        self.temporary_workspace = tempfile.TemporaryDirectory(prefix="axyron-code-writer-")
        self.workspace = Path(self.temporary_workspace.name).resolve()
        os.chdir(self.workspace)
        self.handler = next(
            spec.handler for spec in build_tool_specs()
            if spec.tool_id == "code_writer"
        )

    def tearDown(self):
        os.chdir(self.original_cwd)
        self.temporary_workspace.cleanup()

    def test_writer_remains_classified_as_mutating(self):
        self.assertEqual(tool_risk("code_writer"), "mutating")

    def test_writes_exact_content_inside_workspace(self):
        content = "AXYRON isolated write ✓\n"
        result = self.handler({"path": "nested/probe.txt", "content": content})

        target = self.workspace / "nested" / "probe.txt"
        self.assertEqual(result["status"], "ok")
        self.assertEqual(target.read_text(encoding="utf-8"), content)
        self.assertEqual(result["bytes"], len(content.encode("utf-8")))
        self.assertEqual(target.resolve().parent, (self.workspace / "nested").resolve())

    def test_rejects_parent_traversal_and_absolute_outside_path(self):
        outside = self.workspace.parent / "axyron-code-writer-outside-probe.txt"
        for path in ("../axyron-code-writer-outside-probe.txt", str(outside)):
            with self.subTest(path=path):
                with self.assertRaises(PermissionError):
                    self.handler({"path": path, "content": "must not be written"})
        self.assertFalse(outside.exists())

    def test_rejects_git_metadata_paths(self):
        with self.assertRaisesRegex(ValueError, "unsafe path"):
            self.handler({"path": ".git/config", "content": "not allowed"})
        self.assertFalse((self.workspace / ".git").exists())

    def test_rejects_symlinked_parent_escape(self):
        with tempfile.TemporaryDirectory(prefix="axyron-code-writer-outside-") as outside_dir:
            link = self.workspace / "linked"
            try:
                link.symlink_to(Path(outside_dir), target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"directory symlinks unavailable: {exc}")

            outside_file = Path(outside_dir) / "escape.txt"
            with self.assertRaises(PermissionError):
                self.handler({"path": "linked/escape.txt", "content": "must not escape"})
            self.assertFalse(outside_file.exists())

    def test_rejects_oversized_content_before_creating_file(self):
        target = self.workspace / "too-large.txt"
        with self.assertRaisesRegex(ValueError, "content too large"):
            self.handler({"path": str(target), "content": "x" * 200001})
        self.assertFalse(target.exists())

    def test_rejects_non_string_content(self):
        target = self.workspace / "invalid.txt"
        with self.assertRaisesRegex(ValueError, "content must be string"):
            self.handler({"path": str(target), "content": b"bytes"})
        self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
