import unittest, asyncio
from unittest import mock
from core.platform.contract import encode_inference_request, decode_inference_response, CONTRACT_VERSION
from core.platform.inference import InferenceRequest, InferenceMessage, MessageRole
from core.platform.runtime import generate_text

class PlatformInferenceContractMockTests(unittest.TestCase):
    def test_contract_roundtrip(self):
        req=InferenceRequest(task_id='t1',correlation_id='c1',messages=(InferenceMessage(MessageRole.USER,'hi'),))
        payload=encode_inference_request(req)
        self.assertEqual(payload['contract_version'],CONTRACT_VERSION)
        res=decode_inference_response({'contract_version':CONTRACT_VERSION,'request_id':payload['request_id'],'content':'ok'}, payload['request_id'])
        self.assertEqual(res.content,'ok')
    def test_generate_text_uses_provider_when_configured(self):
        class DummyProvider:
            async def generate(self, req):
                from core.platform.inference import InferenceResult
                return InferenceResult(request_id=req.request_id, provider_request_id='p1', content='hello', finish_reason='stop', untrusted=True)
        with mock.patch('core.platform.runtime.build_platform_inference_provider', return_value=DummyProvider()):
            out=asyncio.run(generate_text('hi'))
        self.assertEqual(out['status'],'ok'); self.assertEqual(out['output'],'hello')

if __name__=='__main__': unittest.main()
