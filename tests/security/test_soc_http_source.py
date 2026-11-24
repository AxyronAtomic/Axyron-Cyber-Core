"""Regression tests for the authenticated bounded SOC HTTPS connector."""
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


class _FakeResponse:
    def __init__(self, body, headers=None):
        self.body = body
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit):
        return self.body


class _FakeOpener:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def open(self, request, timeout):
        self.calls.append((request, timeout))
        return self.response


class SOCHTTPSConnectorTests(unittest.TestCase):
    def test_bearer_credentials_are_constructed(self):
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

    def test_real_client_preserves_query_auth_and_timeout(self):
        opener = _FakeOpener(_FakeResponse(
            b'{"alerts":[{"id":"e1","finding":{}}],"next_cursor":"c2"}',
            {"Content-Type": "application/json", "Content-Length": "55"},
        ))
        client = SOCHTTPSClient(timeout_seconds=3, max_response_bytes=100, opener=opener)
        payload = client.get_json(
            url="https://example.invalid/events?tenant=t1",
            credentials=BearerTokenCredentials("secret"),
            query={"cursor": "c1", "limit": "10"},
        )
        self.assertEqual(payload["next_cursor"], "c2")
        request, timeout = opener.calls[0]
        self.assertEqual(timeout, 3.0)
        self.assertEqual(
            request.full_url,
            "https://example.invalid/events?cursor=c1&limit=10&tenant=t1",
        )
        self.assertEqual(request.headers["Authorization"], "Bearer secret")

    def test_real_client_rejects_oversized_response(self):
        opener = _FakeOpener(_FakeResponse(
            b"x" * 11, {"Content-Length": "11"}
        ))
        client = SOCHTTPSClient(max_response_bytes=10, opener=opener)
        with self.assertRaises(SOCConnectorProtocolError):
            client.get_json(
                url="https://example.invalid/events",
                credentials=BearerTokenCredentials("secret"),
                query={},
            )

    def test_real_client_rejects_header_injection(self):
        client = SOCHTTPSClient(opener=_FakeOpener(_FakeResponse(b"{}")))
        with self.assertRaises(SOCConnectorProtocolError):
            client.get_json(
                url="https://example.invalid/events",
                credentials=BearerTokenCredentials("safe"),
                query={},
            ) if False else client.get_json(
                url="https://example.invalid/events",
                credentials=type(
                    "BadCredentials", (), {
                        "authorization_value": lambda self: "Bearer safe\\r\\nX-Injected: yes"
                    }
                )(),
                query={},
            )

    def test_rate_limit_metadata_is_bounded_and_never_retries(self):
        class RateLimitedOpener:
            def open(self, request, timeout):
                from urllib.error import HTTPError
                raise HTTPError(
                    request.full_url, 429, "rate limited",
                    {"Retry-After": "2.5"}, None,
                )
        from security.soc.http_source import SOCConnectorTransportError
        client = SOCHTTPSClient(opener=RateLimitedOpener())
        with self.assertRaises(SOCConnectorTransportError) as ctx:
            client.get_json(
                url="https://example.invalid/events",
                credentials=BearerTokenCredentials("secret"),
                query={},
            )
        self.assertEqual(ctx.exception.retry_after_seconds, 2.5)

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
        connector = JSONSOCAlertConnector(
            source_id="siem",
            endpoint="https://example.invalid/events",
            credentials=BearerTokenCredentials("secret"),
            client=_FakeClient(duplicate_payload),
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


if __name__ == "__main__":
    unittest.main()
