import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock


class ServeCatalogWiringTests(unittest.TestCase):
    def test_serve_catalog_flag_wires_and_closes_evidence_store(self):
        from core.service import local_api
        calls = {}

        class DummySecurity:
            runtime = type("R", (), {
                "authorizer": object(), "license_guard": None, "audit": object()
            })()

            def close(self):
                calls["closed"] = True

        class DummyStore:
            def close(self):
                calls["store_closed"] = True

        class DummyEvidenceStore:
            def __init__(self, path):
                calls["evidence_path"] = str(path)

            def close(self):
                calls["evidence_closed"] = True

        class DummyServer:
            def serve_forever(self):
                calls["served"] = True
                raise KeyboardInterrupt

            def server_close(self):
                calls["server_closed"] = True

        def fake_build_catalog_runtime(
            *, orchestrator, authorizer, tool_registry=None,
            evidence_store=None, audit_trail=None,
        ):
            calls["catalog"] = (
                orchestrator is not None,
                authorizer is DummySecurity.runtime.authorizer,
                evidence_store is not None,
                audit_trail is DummySecurity.runtime.audit,
            )
            return object()

        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(local_api, "initialize_local_state", return_value=DummyStore()), \
                 mock.patch.object(local_api, "initialize_local_security_runtime", return_value=DummySecurity()), \
                 mock.patch("core.evidence.sqlite_store.SQLiteEvidenceStore", DummyEvidenceStore), \
                 mock.patch("core.state.paths.default_evidence_db_path", return_value=Path(td) / "evidence.db"), \
                 mock.patch.object(local_api, "ThreadingHTTPServer", return_value=DummyServer()), \
                 mock.patch("core.service.catalog_wiring.build_catalog_runtime", side_effect=fake_build_catalog_runtime):
                with self.assertRaises(KeyboardInterrupt):
                    local_api.serve(state_db=os.path.join(td, "state.db"), catalog=True)

        self.assertEqual(calls.get("catalog"), (True, True, True, True))
        self.assertTrue(calls.get("evidence_closed"))
        self.assertTrue(calls.get("served"))

    def test_serve_catalog_arg_must_be_bool(self):
        from core.service.local_api import serve
        with self.assertRaises(TypeError):
            serve(catalog="yes")


if __name__ == "__main__":
    unittest.main()
