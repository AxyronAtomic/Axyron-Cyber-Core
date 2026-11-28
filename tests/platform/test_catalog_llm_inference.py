import os, unittest
from unittest import mock
from core.catalog.tools import build_tool_specs

class CatalogLLMInferenceToolTests(unittest.TestCase):
    def test_unconfigured_runtime_is_fail_closed(self):
        spec=next(s for s in build_tool_specs() if s.tool_id=='llm_inference')
        with mock.patch.dict(os.environ, {}, clear=True):
            res=spec.handler({'prompt':'hello'})
        self.assertEqual(res['mode'],'model-runtime-not-attached')
        self.assertEqual(res['status'],'unavailable')

if __name__=='__main__': unittest.main()
