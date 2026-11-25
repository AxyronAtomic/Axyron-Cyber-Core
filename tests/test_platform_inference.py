from __future__ import annotations

import asyncio
import unittest

from core.platform import (
    InferenceMessage, InferenceRequest, InferenceResult, MessageRole,
    PlatformAPIError, PlatformInferenceProvider,
)


class _Client:
    def __init__(self, response=None):
        self.response = response or {"reply": "generated"}
        self.calls = []
    async def post_json(self, endpoint, payload, *, bearer_token, request_id=None):
        self.calls.append((endpoint, payload, bearer_token, request_id))
        return self.response


def _request():
    return InferenceRequest(
        task_id="task-1", correlation_id="corr-1",
        messages=(InferenceMessage(MessageRole.USER, "summarize this alert"),),
    )


class PlatformInferenceTests(unittest.TestCase):
    def _provider(self, client, **overrides):
        options = dict(
            client=client, endpoint="v1/inference", token_provider=lambda: "short-lived",
            request_encoder=lambda request: {"request_id": request.request_id,
                                             "messages": [m.content for m in request.messages]},
            response_decoder=lambda response, request_id: InferenceResult(
                request_id=request_id, provider_request_id="platform-1",
                content=response["reply"],
            ),
        )
        options.update(overrides)
        return PlatformInferenceProvider(**options)

    def test_maps_internal_request_through_injected_platform_contract(self):
        client = _Client()
        request = _request()
        result = asyncio.run(self._provider(client).generate(request))
        self.assertEqual(result.content, "generated")
        self.assertTrue(result.untrusted)
        endpoint, payload, token, request_id = client.calls[0]
        self.assertEqual(endpoint, "v1/inference")
        self.assertEqual(payload["request_id"], request.request_id)
        self.assertEqual(token, "short-lived")
        self.assertEqual(request_id, request.request_id)

    def test_supports_async_token_provider(self):
        async def token():
            return "async-token"
        client = _Client()
        asyncio.run(self._provider(client, token_provider=token).generate(_request()))
        self.assertEqual(client.calls[0][2], "async-token")

    def test_rejects_context_over_budget_before_network(self):
        client = _Client()
        provider = self._provider(client, max_context_chars=4)
        with self.assertRaisesRegex(ValueError, "character budget"):
            asyncio.run(provider.generate(_request()))
        self.assertEqual(client.calls, [])

    def test_decoder_cannot_return_trusted_or_wrong_request_result(self):
        client = _Client()
        provider = self._provider(client, response_decoder=lambda response, request_id:
                                  InferenceResult(request_id="different", provider_request_id=None, content="x"))
        with self.assertRaisesRegex(PlatformAPIError, "correlation"):
            asyncio.run(provider.generate(_request()))
        provider = self._provider(client, response_decoder=lambda response, request_id:
                                  InferenceResult(request_id=request_id, provider_request_id=None,
                                                  content="x", untrusted=False))
        with self.assertRaises(PlatformAPIError):
            asyncio.run(provider.generate(_request()))

    def test_token_provider_failure_is_sanitized(self):
        client = _Client()
        def fail():
            raise RuntimeError("secret-value")
        with self.assertRaises(PlatformAPIError) as caught:
            asyncio.run(self._provider(client, token_provider=fail).generate(_request()))
        self.assertNotIn("secret-value", str(caught.exception))
        self.assertEqual(client.calls, [])

    def test_rejects_invalid_request_id_before_credentials_or_network(self):
        client = _Client()
        token_calls = []
        def token_provider():
            token_calls.append(True)
            return "secret-token"
        provider = self._provider(client, token_provider=token_provider)
        for request_id in ("contains space", "line\\nbreak", "ñ", "x" * 129):
            with self.subTest(request_id=repr(request_id)), self.assertRaises(ValueError):
                InferenceRequest(
                    task_id="task", correlation_id="corr",
                    messages=(InferenceMessage(MessageRole.USER, "hello"),),
                    request_id=request_id,
                )
        self.assertEqual(token_calls, [])
        self.assertEqual(client.calls, [])

    def test_rejects_invalid_request_shapes_and_token_budgets(self):
        with self.assertRaises(ValueError):
            InferenceRequest(task_id="t", correlation_id="c", messages=())
        with self.assertRaises(ValueError):
            InferenceRequest(task_id="t", correlation_id="c",
                             messages=(InferenceMessage(MessageRole.USER, "x"),),
                             max_output_tokens=0)
        with self.assertRaises(TypeError):
            InferenceMessage("user", "text")


if __name__ == "__main__":
    unittest.main()
