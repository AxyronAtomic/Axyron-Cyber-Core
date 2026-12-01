import threading
import unittest
from types import SimpleNamespace

from core.service.local_api import _Handler


class _DuplicateLengthHeaders(dict):
    def get_all(self, name, default=None):
        if name.lower() == "content-length":
            return ["2", "3"]
        return default or []


class CatalogHttpGateTests(unittest.TestCase):
    def _handler(self, enabled):
        handler = object.__new__(_Handler)
        handler.path = "/v1/catalog/submit"
        handler.runtime = SimpleNamespace(audit=object())
        handler.catalog_enabled = enabled
        handler.client_address = ("127.0.0.1", 12345)
        handler.server = SimpleNamespace(
            _rate={},
            _rate_lock_local=threading.Lock(),
        )
        handler.headers = {}
        handler.responses = []
        handler._audit_http = lambda *args, **kwargs: True
        handler._json = lambda status, payload: handler.responses.append((status, payload))
        handler._bearer = lambda: None
        return handler

    def test_duplicate_json_keys_are_rejected(self):
        from core.service.local_api import _strict_json_object
        with self.assertRaisesRegex(ValueError, "duplicate JSON object key"):
            _strict_json_object([("requested_by", "alice"), ("requested_by", "bob")])

    def test_catalog_submit_is_hidden_when_catalog_flag_is_disabled(self):
        handler = self._handler(False)
        handler.do_POST()
        self.assertEqual(handler.responses[0][0], 404)
        self.assertEqual(handler.responses[0][1]["error"], "catalog-disabled")

    def test_duplicate_content_length_is_rejected(self):
        handler = self._handler(True)
        handler.headers = _DuplicateLengthHeaders()
        handler._bearer = lambda: "test-token"
        handler.do_POST()
        self.assertEqual(handler.responses[0][0], 400)
        self.assertEqual(handler.responses[0][1]["error"], "invalid-request-framing")

    def test_catalog_submit_reaches_authentication_when_enabled(self):
        handler = self._handler(True)
        handler.do_POST()
        self.assertEqual(handler.responses[0][0], 401)
        self.assertEqual(handler.responses[0][1]["error"], "bearer-authentication-required")


if __name__ == "__main__":
    unittest.main()
