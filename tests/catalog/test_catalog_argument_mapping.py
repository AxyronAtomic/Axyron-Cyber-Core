"""Regression tests for catalog tool argument mapping and handler defaults."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from core.catalog.runtime import CatalogRuntime
from core.catalog.tools import build_tool_specs, h_profiler
from core.permissions.tool_schema import validate_schema


class CatalogArgumentMappingTests(unittest.TestCase):
    def _tool(self, tool_id: str):
        return next(spec for spec in build_tool_specs() if spec.tool_id == tool_id)

    def _validated_call(self, tool_id: str, target: str = ".", params=None):
        params = params or {}
        mapped = CatalogRuntime._map_args(tool_id, target, params)
        self.assertIsNotNone(mapped, tool_id)
        spec = self._tool(tool_id)
        validate_schema(mapped, spec.args_schema)
        return spec.handler(mapped)

    def test_document_parser_mapping_uses_content_field(self) -> None:
        mapped = CatalogRuntime._map_args("document_parser", "README.md", {})
        self.assertIn("content", mapped)
        self.assertNotIn("html", mapped)
        result = self._validated_call(
            "document_parser", params={"content": "key: value\nother: 2\n"}
        )
        self.assertEqual(result["status"], "ok")

    def test_sql_executor_and_database_manager_preserve_db_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            db_path = root / "sample.sqlite3"
            import sqlite3

            connection = sqlite3.connect(db_path)
            connection.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT)")
            connection.execute("INSERT INTO items(name) VALUES ('alpha')")
            connection.commit()
            connection.close()
            previous = os.getcwd()
            os.chdir(root)
            try:
                result = self._validated_call(
                    "sql_executor",
                    params={"query": "SELECT name FROM items", "db_path": "sample.sqlite3"},
                )
                self.assertEqual(result["status"], "ok")
                self.assertEqual(result["rows"], [["alpha"]])

                tables = self._validated_call(
                    "database_manager",
                    params={"action": "tables", "db_path": "sample.sqlite3"},
                )
                self.assertEqual(tables["status"], "ok")
                self.assertEqual(tables["tables"], ["items"])
            finally:
                os.chdir(previous)

    def test_read_only_default_actions_validate_and_execute(self) -> None:
        knowledge = self._validated_call("knowledge_graph")
        self.assertEqual(knowledge["status"], "ok")
        self.assertEqual(knowledge["action"], "query")

        processes = self._validated_call("process_manager")
        self.assertEqual(processes["status"], "ok")
        self.assertEqual(processes["action"], "list")

        incident = self._validated_call("incident_manager")
        self.assertEqual(incident["status"], "unavailable")
        self.assertEqual(incident["action"], "list")

        policy = self._validated_call("policy_engine", target="analyze")
        self.assertEqual(policy["status"], "ok")
        self.assertEqual(policy["action"], "preview")

        memory = self._validated_call("memory_manager")
        self.assertEqual(memory["status"], "unavailable")
        self.assertEqual(memory["reason"], "authorized-principal-scoped-memory-adapter-not-attached")

    def test_parameterized_tools_forward_supplied_domain_data(self) -> None:
        analytics = self._validated_call(
            "analytics_engine",
            params={"operation": "summary", "values": [1, 2, 3, 4]},
        )
        self.assertEqual(analytics["status"], "ok")
        self.assertEqual(analytics["mean"], 2.5)

        evaluation = self._validated_call(
            "model_evaluator",
            params={"model": "local", "cases": [
                {"expected": "true", "produced": "true"},
                {"expected": "false", "produced": "true"},
            ]},
        )
        self.assertEqual(evaluation["status"], "ok")
        self.assertEqual(evaluation["metrics"]["count"], 2)

        training = self._validated_call(
            "training_config_validator",
            params={"config": {
                "framework": "pytorch",
                "epochs": 2,
                "batch_size": 8,
                "learning_rate": 0.001,
                "optimizer": "adam",
                "dataset_ref": "dataset:demo",
            }},
        )
        self.assertEqual(training["status"], "ok")
        self.assertTrue(training["valid"])

    def test_parameterized_tools_report_unavailable_without_domain_data(self) -> None:
        for tool_id in ("model_evaluator", "analytics_engine", "training_config_validator"):
            with self.subTest(tool_id=tool_id):
                result = self._validated_call(tool_id)
                self.assertEqual(result["status"], "unavailable", result)

    def test_memory_mapping_keeps_injected_identity_out(self) -> None:
        mapped = CatalogRuntime._map_args("memory_manager", "case-A", {
            "query": "needle",
            "principal_id": "attacker",
            "db_path": "/tmp/untrusted.sqlite3",
        })
        self.assertEqual(mapped, {"action": "stats", "query": "needle"})

    def test_profiler_accepts_directory_target(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "package").mkdir()
            (root / "package" / "app.py").write_text(
                "def add(a, b):\n"
                "    if a:\n"
                "        return a + b\n"
                "    return b\n",
                encoding="utf-8",
            )
            previous = os.getcwd()
            os.chdir(root)
            try:
                result = h_profiler({"target": "."})
            finally:
                os.chdir(previous)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["files_profiled"], 1)
        self.assertEqual(result["function_count"], 1)
        self.assertEqual(result["complexity"]["branches"], 1)

    def test_profiler_reports_partial_when_directory_has_no_python(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "README.md").write_text("# empty\n", encoding="utf-8")
            previous = os.getcwd()
            os.chdir(root)
            try:
                result = h_profiler({"target": "."})
            finally:
                os.chdir(previous)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["reason"], "no-python-sources-found")


if __name__ == "__main__":
    unittest.main()
