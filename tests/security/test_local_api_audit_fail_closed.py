"""HTTP audit writes must fail closed, never silently authorize unlogged requests."""
import unittest

from core.audit import InMemoryAuditTrail
from core.service.local_api import _Handler


class _Runtime:
    def __init__(self, audit):
        self.audit = audit


class _BrokenAudit:
    def append(self, event):
        raise RuntimeError("audit disk unavailable")


class LocalApiAuditFailClosedTests(unittest.TestCase):
    def test_successful_append_returns_true(self):
        runtime = _Runtime(InMemoryAuditTrail())
        self.assertTrue(_Handler._audit_http(
            object(), runtime, principal_id="p", action="http.authorize",
            resource="/v1/authorize", allowed=True, reason="ok",
        ))

    def test_failed_append_returns_false_instead_of_proceeding(self):
        runtime = _Runtime(_BrokenAudit())
        with self.assertLogs("core.service.local_api", level="ERROR"):
            self.assertFalse(_Handler._audit_http(
                object(), runtime, principal_id="p", action="http.authorize",
                resource="/v1/authorize", allowed=True, reason="ok",
            ))

    def test_missing_audit_trail_returns_false(self):
        self.assertFalse(_Handler._audit_http(
            object(), object(), principal_id=None, action="http.authorize",
            resource="/v1/authorize", allowed=False, reason="denied",
        ))


if __name__ == "__main__":
    unittest.main()
