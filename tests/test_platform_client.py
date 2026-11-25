from __future__ import annotations

import asyncio
import io
import json
import unittest
from email.message import Message
from unittest.mock import patch

from core.platform.client import PlatformAPIClient, PlatformAPIError


class _Response:
    def __init__(self, body: bytes, *, status: int = 200, content_type: str = "application/json"):
        self.status = status
        self.headers = Message()
        self.headers["Content-Type"] = content_type
        self._stream = io.BytesIO(body)
    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)
    def __enter__(self):
        return self
    def __exit__(self, *args):
        self._stream.close()


class _BrokenResponse(_Response):
    def read(self, size: int = -1) -> bytes:
        raise RuntimeError("private response stream detail")


class PlatformAPIClientTests(unittest.TestCase):
    def test_https_post_sends_bearer_and_returns_json_object(self):
        response = _Response(b'{"request_id":"r1","output":{"text":"hello"}}')
        client = PlatformAPIClient("https://platform.example/api", timeout_seconds=3)
        with patch.object(client._opener, "open", return_value=response) as opened:
            result = asyncio.run(client.post_json("v1/inference", {"input": "hello"}, bearer_token="secret-token"))
        self.assertEqual(result["request_id"], "r1")
        request = opened.call_args.args[0]
        self.assertEqual(request.full_url, "https://platform.example/api/v1/inference")
        self.assertEqual(request.get_header("Authorization"), "Bearer secret-token")
        self.assertEqual(json.loads(request.data), {"input": "hello"})
        self.assertEqual(opened.call_args.kwargs["timeout"], 3.0)

    def test_rejects_non_https_base_and_unsafe_endpoint(self):
        for base in ("http://platform.example", "https://user:pass@platform.example",
                     "https://platform.example?token=x", "https://platform.example/a/../b",
                     "https://platform.example/a%2fb", "https://platform.example:99999",
                     "https://platform.example\\evil", " https://platform.example"):
            with self.subTest(base=base), self.assertRaises(ValueError):
                PlatformAPIClient(base)
        client = PlatformAPIClient("https://platform.example")
        for endpoint in ("/v1/inference", "../admin", "%2e%2e/admin",
                        "v1%2f..%2fadmin", "v1%5cadmin", "v1/%0aheader",
                        "https://evil.example/x", "v1/x?token=y"):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                asyncio.run(client.post_json(endpoint, {}, bearer_token="token"))

    def test_rejects_non_finite_timeout_and_invalid_limits(self):
        for timeout in (float("nan"), float("inf"), float("-inf"), 0, -1, True):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                PlatformAPIClient("https://platform.example", timeout_seconds=timeout)
        for name in ("max_request_bytes", "max_response_bytes"):
            for value in (0, -1, True, 1.5):
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    PlatformAPIClient("https://platform.example", **{name: value})

    def test_rejects_line_breaks_in_bearer_token_before_network_access(self):
        client = PlatformAPIClient("https://platform.example")
        with patch.object(client._opener, "open") as opened:
            for token in ("bad\ntoken", "bad\rtoken"):
                with self.subTest(token=repr(token)), self.assertRaises(ValueError):
                    asyncio.run(client.post_json("v1/inference", {}, bearer_token=token))
        opened.assert_not_called()

    def test_rejects_oversized_request_before_network_access(self):
        client = PlatformAPIClient("https://platform.example", max_request_bytes=4)
        with patch.object(client._opener, "open") as opened:
            with self.assertRaisesRegex(ValueError, "size limit"):
                asyncio.run(client.post_json("v1/inference", {"a": "long"}, bearer_token="token"))
        opened.assert_not_called()

    def test_rejects_oversized_non_json_and_non_object_responses(self):
        cases = [
            (_Response(b"12345"), 4, "size limit"),
            (_Response(b"plain", content_type="text/plain"), 100, "not JSON"),
            (_Response(b"[]"), 100, "JSON object"),
        ]
        for response, limit, message in cases:
            client = PlatformAPIClient("https://platform.example", max_response_bytes=limit)
            with self.subTest(message=message), patch.object(client._opener, "open", return_value=response):
                with self.assertRaisesRegex(PlatformAPIError, message):
                    asyncio.run(client.post_json("v1/inference", {}, bearer_token="token"))

    def test_rejects_duplicate_keys_non_finite_constants_and_invalid_utf8(self):
        cases = (b'{"role":"user","role":"admin"}',
                 b'{"score":NaN}', b'{"score":Infinity}', b'\xff')
        client = PlatformAPIClient("https://platform.example")
        for body in cases:
            with self.subTest(body=body), patch.object(client._opener, "open", return_value=_Response(body)):
                with self.assertRaisesRegex(PlatformAPIError, "invalid JSON"):
                    asyncio.run(client.post_json("v1/inference", {}, bearer_token="token"))

    def test_http_error_does_not_leak_response_body_or_credentials(self):
        import urllib.error
        client = PlatformAPIClient("https://platform.example")
        error = urllib.error.HTTPError("https://platform.example", 401, "unauthorized", {}, io.BytesIO(b"secret-token"))
        with patch.object(client._opener, "open", side_effect=error):
            with self.assertRaises(PlatformAPIError) as caught:
                asyncio.run(client.post_json("v1/inference", {}, bearer_token="secret-token"))
        self.assertEqual(caught.exception.status_code, 401)
        self.assertNotIn("secret-token", str(caught.exception))

    def test_rejects_malformed_json_and_transport_errors_without_leaking_details(self):
        import urllib.error
        client = PlatformAPIClient("https://platform.example")
        malformed = _Response(b"{not-json")
        with patch.object(client._opener, "open", return_value=malformed):
            with self.assertRaisesRegex(PlatformAPIError, "invalid JSON"):
                asyncio.run(client.post_json("v1/inference", {}, bearer_token="secret"))

        failure = urllib.error.URLError("secret-token and private-host detail")
        with patch.object(client._opener, "open", side_effect=failure):
            with self.assertRaises(PlatformAPIError) as caught:
                asyncio.run(client.post_json("v1/inference", {}, bearer_token="secret-token"))
        self.assertNotIn("secret-token", str(caught.exception))
        self.assertNotIn("private-host", str(caught.exception))

    def test_redirect_is_not_followed_and_status_is_reported(self):
        import urllib.error
        client = PlatformAPIClient("https://platform.example")
        redirect = urllib.error.HTTPError(
            "https://platform.example/v1/inference", 307, "redirect",
            {"Location": "https://attacker.example/collect"}, io.BytesIO(b""),
        )
        with patch.object(client._opener, "open", side_effect=redirect) as opened:
            with self.assertRaises(PlatformAPIError) as caught:
                asyncio.run(client.post_json("v1/inference", {}, bearer_token="secret"))
        self.assertEqual(caught.exception.status_code, 307)
        opened.assert_called_once()

    def test_rejects_non_finite_json_payload_before_network_access(self):
        client = PlatformAPIClient("https://platform.example")
        with patch.object(client._opener, "open") as opened:
            with self.assertRaisesRegex(ValueError, "finite JSON"):
                asyncio.run(client.post_json(
                    "v1/inference", {"confidence": float("nan")}, bearer_token="token"
                ))
        opened.assert_not_called()

    def test_payload_free_observer_reports_success(self):
        events = []
        client = PlatformAPIClient("https://platform.example", observer=events.append)
        with patch.object(client._opener, "open", return_value=_Response(b'{"ok":true}')):
            asyncio.run(client.post_json("v1/inference", {"private": "request-body"},
                                          bearer_token="secret-token", request_id="req-123"))
        event = events[-1]
        self.assertEqual((event.request_id, event.endpoint, event.outcome, event.status_code),
                         ("req-123", "v1/inference", "success", 200))
        self.assertGreater(event.request_bytes, 0)
        self.assertGreater(event.response_bytes, 0)
        self.assertNotIn("secret-token", repr(event))
        self.assertNotIn("request-body", repr(event))

    def test_observer_failure_does_not_change_request_result(self):
        def broken_observer(event):
            raise RuntimeError("telemetry backend secret")
        client = PlatformAPIClient("https://platform.example", observer=broken_observer)
        with patch.object(client._opener, "open", return_value=_Response(b'{"ok":true}')):
            result = asyncio.run(client.post_json("v1/inference", {}, bearer_token="token"))
        self.assertEqual(result, {"ok": True})

    def test_request_id_is_validated_before_network_access(self):
        client = PlatformAPIClient("https://platform.example")
        with patch.object(client._opener, "open") as opened:
            for request_id in ("", "contains space", "bad\\nvalue", "x" * 129):
                with self.subTest(request_id=repr(request_id)), self.assertRaises(ValueError):
                    asyncio.run(client.post_json("v1/inference", {}, bearer_token="token",
                                                  request_id=request_id))
        opened.assert_not_called()

    def test_unexpected_opener_and_response_stream_errors_are_sanitized(self):
        client = PlatformAPIClient("https://platform.example")
        failures = (
            RuntimeError("private opener implementation detail"),
            None,
        )
        for index, failure in enumerate(failures):
            with self.subTest(stage="open" if index == 0 else "read"):
                side_effect = failure if failure is not None else _BrokenResponse(b"")
                with patch.object(client._opener, "open", side_effect=side_effect):
                    with self.assertRaisesRegex(PlatformAPIError, "request failed") as caught:
                        asyncio.run(client.post_json(
                            "v1/inference", {}, bearer_token="secret-token"
                        ))
                self.assertNotIn("private opener", str(caught.exception))
                self.assertNotIn("private response stream", str(caught.exception))
                self.assertNotIn("secret-token", str(caught.exception))

    def test_bearer_token_validation_distinguishes_crlf_from_letters(self):
        client = PlatformAPIClient("https://platform.example")
        with patch.object(client._opener, "open", return_value=_Response(b'{"ok":true}')) as opened:
            result = asyncio.run(client.post_json("v1/inference", {}, bearer_token="abc"))
        self.assertEqual(result, {"ok": True})
        self.assertEqual(opened.call_count, 1)

        with patch.object(client._opener, "open") as opened:
            for token in ("\\nabc", "\\rabc"):
                with self.subTest(token=repr(token)), self.assertRaises(ValueError):
                    asyncio.run(client.post_json("v1/inference", {}, bearer_token=token))
        opened.assert_not_called()

    def test_auth_forbidden_server_and_rate_limit_errors_are_single_attempt_and_sanitized(self):
        import urllib.error
        for status in (401, 403, 429, 500, 502, 503):
            events = []
            client = PlatformAPIClient("https://platform.example", observer=events.append)
            error = urllib.error.HTTPError(
                "https://platform.example/v1/inference", status, "private reason",
                {"Retry-After": "1"}, io.BytesIO(b"private body with secret-token"),
            )
            with self.subTest(status=status), patch.object(
                client._opener, "open", side_effect=error
            ) as opened:
                with self.assertRaises(PlatformAPIError) as caught:
                    asyncio.run(client.post_json(
                        "v1/inference", {}, bearer_token="secret-token",
                        request_id=f"http-{status}",
                    ))
            self.assertEqual(caught.exception.status_code, status)
            self.assertEqual(opened.call_count, 1)
            self.assertEqual(len(events), 1)
            self.assertEqual((events[0].outcome, events[0].status_code),
                             ("http_error", status))
            self.assertNotIn("secret-token", str(caught.exception))
            self.assertNotIn("private body", repr(events[0]))

    def test_rate_limit_is_reported_without_retry_or_body_leak(self):
        import urllib.error
        events = []
        client = PlatformAPIClient("https://platform.example", observer=events.append)
        error = urllib.error.HTTPError("https://platform.example/v1/inference", 429,
                                       "rate limited", {"Retry-After": "30"},
                                       io.BytesIO(b"private response"))
        with patch.object(client._opener, "open", side_effect=error) as opened:
            with self.assertRaises(PlatformAPIError) as caught:
                asyncio.run(client.post_json("v1/inference", {}, bearer_token="secret",
                                              request_id="rate-1"))
        self.assertEqual(caught.exception.status_code, 429)
        self.assertEqual(opened.call_count, 1)
        self.assertEqual((events[0].outcome, events[0].status_code), ("http_error", 429))
        self.assertNotIn("private response", repr(events[0]))
        self.assertNotIn("secret", repr(events[0]))


if __name__ == "__main__":
    unittest.main()
