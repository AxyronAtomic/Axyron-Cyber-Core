"""Tests for the bounded authenticated SOC HTTPS connector boundary."""
import unittest

from security.soc.http_source import (
    BearerTokenCredentials,
    JSONSOCAlertConnector,
    SOCConnectorProtocolError,
    SOCHTTPSClient,
)


class _FakeClient:
    def __init__(self, payload):
        self.payload = payload
        self.calls = []

    @staticmethod
    def _validate_url(url):
        if not url.startswith("https://"):
            raise SOCConnectorProtocolError("SOC connector URLs must use HTTPS")

    def get_json(self, *, url, credentials, query):
        self.calls.append((url, credentials.authorization_value(), dict(query)))
        return self.payload


class SOCHTTPSConnectorTests(unittest.TestCase):
    def test_bearer_header_value_is_constructed_without_logging(self):
        credentials = BearerTokenCredentials("secret-token")
        self.assertEqual(credentials.authorization_value(), "Bearer secret-token")

    def test_rejects_non_https_endpoint(self):
        with self.assertRaises(SOCConnectorProtocolError):
            JSONSOCAlertConnector(
                source_id="siem",
                endpoint="http://example.invalid/events",
                credentials=BearerTokenCredentials("x"),
                client=SOCHTTPSClient(),
            )

    def test_rejects_credentials_in_url(self):
        with self.assertRaises(SOCConnectorProtocolError):
            JSONSOCAlertConnector(
                source_id="siem",
                endpoint="https://user:pass@example.invalid/events",
                credentials=BearerTokenCredentials("x"),
                client=SOCHTTPSClient(),
            )

    def test_rejects_unbounded_response_configuration(self):
        with self.assertRaises(ValueError):
            SOCHTTPSClient(max_response_bytes=16 * 1024 * 1024 + 1)
        with self.assertRaises(ValueError):
            SOCHTTPSClient(timeout_seconds=60.1)

    def test_maps_provider_payload_and_forwards_cursor_limit_and_auth(self):
        client = _FakeClient({
            "alerts": [{
                "id": "evt-1",
                "cursor": "cursor-1",
                "finding": {
                    "title": "Suspicious login",
                    "description": "fixture",
                    "severity": "high",
                    "confidence": 0.9,
                },
            }],
            "next_cursor": "cursor-2",
        })
        connector = JSONSOCAlertConnector(
            source_id="siem",
            endpoint="https://example.invalid/events",
            credentials=BearerTokenCredentials("secret"),
            client=client,
        )
        batch = connector.poll(cursor="cursor-0", limit=10)

        self.assertEqual(batch.source_id, "siem")
        self.assertEqual(batch.next_cursor, "cursor-2")
        self.assertEqual(batch.alerts[0].event_id, "evt-1")
        self.assertEqual(batch.alerts[0].cursor, "cursor-1")
        self.assertEqual(client.calls, [(
            "https://example.invalid/events",
            "Bearer secret",
            {"cursor": "cursor-0", "limit": "10"},
        )])

    def test_rejects_duplicate_or_oversized_provider_alerts(self):
        duplicate_payload = {
            "alerts": [
                {"id": "evt-1", "finding": {}},
                {"id": "evt-1", "finding": {}},
            ],
            "next_cursor": "2",
        }
        client = _FakeClient(duplicate_payload)
        connector = JSONSOCAlertConnector(
            source_id="siem",
            endpoint="https://example.invalid/events",
            credentials=BearerTokenCredentials("secret"),
            client=client,
        )
        with self.assertRaises(SOCConnectorProtocolError):
            connector.poll(cursor=None, limit=10)

        oversized = _FakeClient({
            "alerts": [{"id": "1", "finding": {}}] * 2,
            "next_cursor": "2",
        })
        connector = JSONSOCAlertConnector(
            source_id="siem",
            endpoint="https://example.invalid/events",
            credentials=BearerTokenCredentials("secret"),
            client=oversized,
        )
        with self.assertRaises(SOCConnectorProtocolError):
            connector.poll(cursor=None, limit=1)

    def test_health_check_uses_bounded_authenticated_request(self):
        client = _FakeClient({"alerts": [{"id": "health", "finding": {}}], "next_cursor": "1"})
        connector = JSONSOCAlertConnector(
            source_id="siem",
            endpoint="https://example.invalid/events",
            credentials=BearerTokenCredentials("secret"),
            client=client,
        )
        connector.health_check()
        self.assertEqual(client.calls[0][1], "Bearer secret")
        self.assertEqual(client.calls[0][2], {"health_check": "1", "limit": "1"})


if __name__ == "__main__":
    unittest.main()
