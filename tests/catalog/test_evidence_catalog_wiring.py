import tempfile
import unittest
from pathlib import Path

from core.audit.trail import InMemoryAuditTrail
from core.catalog.bootstrap import register_catalog_tools
from core.catalog.registries import ToolCatalogRegistry
from core.evidence.sqlite_store import SQLiteEvidenceStore
from core.evidence.tool import AuthorizedEvidenceTool
from core.permissions.tool_registry import ToolRegistry


class EvidenceCatalogWiringTests(unittest.TestCase):
    def test_injected_evidence_handler_is_registered_with_real_schemas(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteEvidenceStore(Path(directory) / "evidence.sqlite3")
            try:
                adapter = AuthorizedEvidenceTool(store, InMemoryAuditTrail())
                catalog = ToolCatalogRegistry(evidence_handler=adapter)
                registry = ToolRegistry()
                count = register_catalog_tools(registry, catalog)
                registered = registry.get("evidence_store")
                self.assertGreater(count, 0)
                self.assertIs(registered.handler, adapter)
                self.assertEqual(
                    registered.manifest.input_schema["required"],
                    ["action", "case_id"],
                )
                self.assertEqual(registered.manifest.output_schema["type"], "object")
                self.assertTrue(registry.verify("evidence_store"))
            finally:
                store.close()

    def test_catalog_argument_mapping_preserves_case_data_but_not_identity(self):
        from core.catalog.runtime import CatalogRuntime
        mapped = CatalogRuntime._map_args("evidence_store", "ignored-target", {
            "action": "store",
            "case_id": "case-A",
            "content_base64": "YWJj",
            "principal_id": "attacker",
            "task_id": "attacker-task",
            "owner": "attacker",
        })
        self.assertEqual(mapped, {
            "action": "store", "case_id": "case-A", "content_base64": "YWJj",
        })
        self.assertNotIn("principal_id", mapped)
        self.assertNotIn("task_id", mapped)
        self.assertNotIn("owner", mapped)

    def test_default_catalog_does_not_claim_evidence_storage_available(self):
        from core.catalog.tools import h_evidence_store
        result = h_evidence_store({"action": "store"})
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["executed"])


if __name__ == "__main__":
    unittest.main()
