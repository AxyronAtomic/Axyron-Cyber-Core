import tempfile
import unittest
from pathlib import Path

from core.permissions.capability import CapabilitySet
from core.permissions.tool import ToolPermissionSet
from core.service.local_api import initialize_local_security_runtime


class LocalSecurityRuntimeStatePathTests(unittest.TestCase):
    def test_configured_state_database_path_is_retained_for_catalog_submissions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state_path = root / "custom-state.sqlite3"
            handle = initialize_local_security_runtime(
                capabilities=CapabilitySet(),
                tool_permissions=ToolPermissionSet(),
                identity_db=root / "identity.sqlite3",
                audit_db=root / "audit.sqlite3",
                state_db=state_path,
            )
            try:
                self.assertEqual(handle.runtime.state_db_path, state_path)
            finally:
                handle.close()


if __name__ == "__main__":
    unittest.main()
