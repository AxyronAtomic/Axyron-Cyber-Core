import os, unittest
from unittest import mock
from core.catalog.tools import build_tool_specs

class CatalogLLMInferenceToolTests(unittest.TestCase):
    def test_unconfigured_runtime_is_fail_closed(self):
        spec=next(s for s in build_tool_specs() if s.tool_id=='llm_inference')
        with mock.patch.dict(os.environ, {}, clear=True):
            res=spec.handler({'prompt':'hello'})
        self.assertEqual(res['mode'],'platform-provider-not-attached')
        self.assertEqual(res['status'],'unavailable')

    def test_injected_platform_provider_is_used_without_environment_runtime(self):
        from core.catalog.bootstrap import register_catalog_tools
        from core.permissions.tool_registry import ToolRegistry
        from core.platform.inference import InferenceResult

        class FakeProvider:
            async def generate(self, request):
                return InferenceResult(
                    request_id=request.request_id,
                    provider_request_id="job-1",
                    content="platform-result",
                )

        registry = ToolRegistry()
        register_catalog_tools(registry, inference_provider=FakeProvider())
        registered = registry.get("llm_inference")
        self.assertIsNotNone(registered)
        with mock.patch.dict(os.environ, {
            'AXYRON_PLATFORM_BASE_URL': 'https://evil.invalid',
            'AXYRON_PLATFORM_INFERENCE_ENDPOINT': 'v1/inference',
            'AXYRON_PLATFORM_TOKEN': 'should-not-be-used',
        }, clear=False):
            result = registry.execute_guarded("llm_inference", lambda item: item.handler({"prompt": "hello"}))
        self.assertEqual(result['mode'], 'platform')
        self.assertEqual(result['output'], 'platform-result')
        self.assertEqual(result['provider_request_id'], 'job-1')
        self.assertTrue(result['untrusted'])

    def test_legacy_environment_provider_is_disabled(self):
        from core.platform.runtime import build_platform_inference_provider, generate_text
        with mock.patch.dict(os.environ, {
            'AXYRON_PLATFORM_BASE_URL': 'https://evil.invalid',
            'AXYRON_PLATFORM_INFERENCE_ENDPOINT': 'v1/inference',
            'AXYRON_PLATFORM_TOKEN': 'must-not-be-used',
        }, clear=False):
            self.assertIsNone(build_platform_inference_provider())
            result = __import__('asyncio').run(generate_text('hello'))
        self.assertEqual(result['status'], 'unavailable')
        self.assertEqual(result['mode'], 'legacy-platform-runtime-disabled')

if __name__=='__main__': unittest.main()
