import tempfile
import unittest
from pathlib import Path

from core.catalog.tools import (
    h_code_reader,
    h_code_search,
    h_code_writer,
    h_dependency_analyzer,
    h_port_scanner,
    h_vulnerability_scanner,
    h_yara_scanner,
    h_evidence_store,
    h_memory_manager,
    h_static_analyzer,
)


class ToolWorkspaceIsolationTests(unittest.TestCase):
    def setUp(self):
        self.workspace = Path.cwd().resolve()
        self.temp = tempfile.TemporaryDirectory(dir=self.workspace)
        self.root = Path(self.temp.name)
        (self.root / "inside.txt").write_text("safe marker\n", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_code_search_rejects_outside_workspace(self):
        with tempfile.TemporaryDirectory() as outside:
            with self.assertRaises(PermissionError):
                h_code_search({"root": outside, "pattern": "secret"})

    def test_code_search_skips_symlink_outside_workspace(self):
        with tempfile.TemporaryDirectory() as outside:
            secret = Path(outside) / "secret.txt"
            secret.write_text("outside-secret-marker\n", encoding="utf-8")
            link = self.root / "external-link.txt"
            try:
                link.symlink_to(secret)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are unavailable")
            result = h_code_search({"root": str(self.root), "pattern": "outside-secret-marker"})
            self.assertEqual(result["hits"], [])

    def test_code_search_returns_workspace_matches(self):
        result = h_code_search({"root": str(self.root), "pattern": "safe marker"})
        self.assertEqual(len(result["hits"]), 1)
        self.assertEqual(result["hits"][0]["path"], str((self.root / "inside.txt").resolve()))

    def test_code_reader_rejects_outside_workspace(self):
        with tempfile.TemporaryDirectory() as outside:
            target = Path(outside) / "secret.txt"
            target.write_text("secret", encoding="utf-8")
            with self.assertRaises(PermissionError):
                h_code_reader({"path": str(target)})

    def test_code_writer_rejects_outside_workspace(self):
        with tempfile.TemporaryDirectory() as outside:
            target = Path(outside) / "blocked.txt"
            with self.assertRaises(PermissionError):
                h_code_writer({"path": str(target), "content": "must not write"})
            self.assertFalse(target.exists())

    def test_code_writer_rejects_symlinked_parent(self):
        with tempfile.TemporaryDirectory() as outside:
            link = self.root / "linked-dir"
            try:
                link.symlink_to(outside, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are unavailable")
            with self.assertRaises(PermissionError):
                h_code_writer({"path": str(link / "escape.txt"), "content": "must not write"})
            self.assertFalse((Path(outside) / "escape.txt").exists())

    def test_static_analyzer_rejects_outside_workspace(self):
        with tempfile.TemporaryDirectory() as outside:
            with self.assertRaises(PermissionError):
                h_static_analyzer({"path": outside})

    def test_dependency_analyzer_rejects_outside_workspace(self):
        with tempfile.TemporaryDirectory() as outside:
            with self.assertRaises(PermissionError):
                h_dependency_analyzer({"path": outside})

    def test_unattached_security_scanners_report_unavailable_not_success(self):
        port_result = h_port_scanner({"target": "example.invalid", "authorized": True, "ports": [443]})
        vuln_result = h_vulnerability_scanner({"target": "example.invalid", "authorized": True})
        yara_result = h_yara_scanner({"content": "sample", "rules": "rule x { condition: false }"})
        self.assertEqual(port_result["status"], "unavailable")
        self.assertEqual(vuln_result["status"], "unavailable")
        # The string-rule scanner runs locally; an unmatched rule reports
        # explicit zero matches, never a claimed detection.
        self.assertEqual(yara_result["status"], "ok")
        self.assertEqual(yara_result["match_count"], 0)
        self.assertFalse(port_result["executed"])
        self.assertFalse(vuln_result["executed"])

    def test_unattached_evidence_store_reports_unavailable(self):
        result = h_evidence_store({"action": "record"})
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["executed"])
        self.assertFalse(result["integrity_protected"])
        self.assertIn("no evidence is stored", result["note"])

    def test_memory_manager_rejects_outside_workspace_database_path(self):
        with tempfile.TemporaryDirectory() as outside:
            db_path = str(Path(outside) / "memory.sqlite")
            # The default handler refuses caller-controlled paths in an explicit
            # unavailable envelope; it must never execute or accept the path.
            result = h_memory_manager({"action": "stats", "db_path": db_path})
            self.assertEqual(result["status"], "unavailable")
            self.assertFalse(result.get("executed", True))
            self.assertIn("rejected", result["reason"])


if __name__ == "__main__":
    unittest.main()
