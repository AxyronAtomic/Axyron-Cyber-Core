import asyncio
import tempfile
import unittest
from pathlib import Path

from core.catalog.service import wire_catalog
from core.memory.store import SQLiteOperationalMemoryStore
from core.memory.tool import AuthorizedMemoryManagerTool
from core.permissions.tool_registry import ToolRegistry


class _Orchestrator:
    def __init__(self):
        self.agents = []

    def register(self, agent):
        self.agents.append(agent)


class CatalogServiceWiringTests(unittest.TestCase):
    def test_memory_adapter_is_injected_as_context_aware_handler(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteOperationalMemoryStore(Path(directory) / "memory.sqlite3")
            try:
                registry = ToolRegistry()
                result = wire_catalog(
                    orchestrator=_Orchestrator(),
                    authorizer=object(),
                    tool_registry=registry,
                    memory_store=store,
                )
                registered = registry.get("memory_manager")
                self.assertIsNotNone(registered)
                self.assertIsInstance(registered.handler, AuthorizedMemoryManagerTool)
                self.assertTrue(result["memory_enabled"])
                spec = result["tool_catalog"].get("memory_manager")
                self.assertFalse(spec.args_schema["additionalProperties"])
                self.assertNotIn("principal_id", spec.args_schema["properties"])
                self.assertNotIn("db_path", spec.args_schema["properties"])
            finally:
                asyncio.run(store.close())

    def test_default_memory_handler_is_unavailable_without_trusted_store(self):
        result = wire_catalog(
            orchestrator=_Orchestrator(),
            authorizer=object(),
            tool_registry=ToolRegistry(),
        )
        handler = result["tool_registry"].get("memory_manager").handler
        response = handler({"action": "search", "query": "anything"})
        self.assertEqual(response["status"], "unavailable")
        self.assertFalse(response["executed"])
        self.assertFalse(result["memory_enabled"])


if __name__ == "__main__":
    unittest.main()
