import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock


class ServeCatalogWiringTests(unittest.TestCase):
    def _serve_and_capture_flag(self, *, catalog):
        from core.service import local_api
        calls = {}

        class DummySecurity:
            runtime = type("R", (), {
                "authorizer": object(), "license_guard": None, "audit": object()
            })()

            def close(self):
                calls["security_closed"] = True

        class DummyStore:
            def close(self):
                calls["state_closed"] = True

        class DummyServer:
            def serve_forever(self):
                calls["catalog_enabled_during_serve"] = local_api._Handler.catalog_enabled
                calls["served"] = True
                raise KeyboardInterrupt

            def server_close(self):
                calls["server_closed"] = True

        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(local_api, "initialize_local_state", return_value=DummyStore()), \
                 mock.patch.object(local_api, "initialize_local_security_runtime", return_value=DummySecurity()), \
                 mock.patch.object(local_api, "ThreadingHTTPServer", return_value=DummyServer()):
                with self.assertRaises(KeyboardInterrupt):
                    local_api.serve(
                        state_db=os.path.join(td, "state.db"),
                        catalog=catalog,
                    )

        self.assertEqual(calls.get("catalog_enabled_during_serve"), catalog)
        self.assertTrue(calls.get("security_closed"))
        self.assertTrue(calls.get("state_closed"))
        self.assertTrue(calls.get("server_closed"))
        self.assertTrue(calls.get("served"))
        self.assertFalse(local_api._Handler.catalog_enabled)

    def test_catalog_submit_is_enabled_only_when_explicitly_requested(self):
        self._serve_and_capture_flag(catalog=True)
        self._serve_and_capture_flag(catalog=False)

    def test_serve_catalog_arg_must_be_bool(self):
        from core.service.local_api import serve
        with self.assertRaises(TypeError):
            serve(catalog="yes")


if __name__ == "__main__":
    unittest.main()
