from __future__ import annotations
import asyncio, io, json, unittest
from email.message import Message
from unittest.mock import patch
from core.platform import InferenceMessage, InferenceRequest, InferenceResult, MessageRole, PlatformAPIClient, PlatformInferenceProvider

class _Response:
    status = 200
    def __init__(self, body):
        self.headers = Message()
        self.headers["Content-Type"] = "application/json"
        self._stream = io.BytesIO(body)
    def read(self, size=-1): return self._stream.read(size)
    def __enter__(self): return self
    def __exit__(self, *args): self._stream.close()

class PlatformMockIntegrationTests(unittest.TestCase):
    def test_provider_client_and_mock_platform_contract_work_end_to_end(self):
        events = []
        client = PlatformAPIClient("https://platform.example/api", observer=events.append)
        provider = PlatformInferenceProvider(
            client=client, endpoint="v1/inference", token_provider=lambda: "ephemeral-token",
            request_encoder=lambda request: {
                "request_id": request.request_id,
                "messages": [{"role": m.role.value, "content": m.content} for m in request.messages],
                "max_output_tokens": request.max_output_tokens,
            },
            response_decoder=lambda response, request_id: InferenceResult(
                request_id=request_id, provider_request_id=response["provider_request_id"],
                content=response["output"]),
        )
        request = InferenceRequest(task_id="task-42", correlation_id="corr-42",
            messages=(InferenceMessage(MessageRole.USER, "triage this alert"),))
        mock_body = json.dumps({"provider_request_id":"platform-job-9",
                                "output":"Potential phishing; validate sender evidence."}).encode()
        with patch.object(client._opener, "open", return_value=_Response(mock_body)) as opened:
            result = asyncio.run(provider.generate(request))
        self.assertEqual(result.content, "Potential phishing; validate sender evidence.")
        self.assertTrue(result.untrusted)
        wire_request = opened.call_args.args[0]
        self.assertEqual(wire_request.full_url, "https://platform.example/api/v1/inference")
        self.assertEqual(wire_request.get_header("Authorization"), "Bearer ephemeral-token")
        self.assertEqual(json.loads(wire_request.data)["request_id"], request.request_id)
        self.assertEqual(events[0].request_id, request.request_id)
        self.assertEqual(events[0].outcome, "success")
        self.assertEqual(events[0].endpoint, "v1/inference")
        self.assertNotIn("ephemeral-token", repr(events[0]))
        self.assertNotIn("triage this alert", repr(events[0]))

if __name__ == "__main__": unittest.main()
