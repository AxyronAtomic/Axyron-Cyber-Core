import unittest
from core.catalog.tools import build_tool_specs

class CatalogToolRiskControlTests(unittest.TestCase):
    def _t(self, tid):
        return next(s for s in build_tool_specs() if s.tool_id==tid).handler
    def test_mutating_infra_actions_denied(self):
        for tid,args,exc in [
            ('docker_manager',{'action':'rm'},PermissionError),
            ('kubernetes_manager',{'action':'delete'},PermissionError),
            ('cloud_manager',{'provider':'aws','action':'terminate'},PermissionError),
            ('process_manager',{'action':'kill'},PermissionError),
        ]:
            with self.assertRaises(exc): self._t(tid)(args)
    def test_network_tools_fail_closed(self):
        h=self._t('http_client')({'url':'https://example.com','method':'GET'})
        self.assertEqual(h['status'],'unavailable'); self.assertFalse(h['executed'])
    def test_sql_read_only(self):
        with self.assertRaises(PermissionError): self._t('sql_executor')({'query':'DELETE FROM t'})
        res=self._t('sql_executor')({'query':'SELECT 1'})
        self.assertEqual(res['status'],'unavailable'); self.assertFalse(res['executed'])
    def test_every_registered_tool_has_a_known_risk_classification(self):
        from core.catalog.registries import ToolCatalogRegistry
        from core.catalog.tool_policy import tool_risk
        tools = ToolCatalogRegistry().list_tools()
        self.assertEqual(len(tools), 70)
        unknown = [tool.tool_id for tool in tools if tool_risk(tool.tool_id) == "unknown"]
        self.assertEqual(unknown, [])

    def test_auth_target_required(self):
        with self.assertRaises(PermissionError): self._t('port_scanner')({'target':'127.0.0.1'})
        res=self._t('port_scanner')({'target':'127.0.0.1','authorized':True})
        self.assertEqual(res['status'],'unavailable')

if __name__=='__main__': unittest.main()
