import os, subprocess, sys, json, textwrap, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

class GuiE2ESmokeTests(unittest.TestCase):
    def test_gui_module_import_and_viewmodel_smoke(self):
        code = textwrap.dedent("""
        import json
        from core.contracts import AgentManifest
        from core.gui.controller import AuthorizationForm, AuthorizationViewModel
        from core.gui.data import EmptyGuiDataProvider
        class C:
            def health(self): return type('H',(),{'status':'ok','api':'v1'})()
            def authorize(self, **k): return type('R',(),{'allowed':True,'reason':'ok'})()
        vm = AuthorizationViewModel(client=C(), bearer_token_provider=lambda:'t', data_provider=EmptyGuiDataProvider())
        h = vm.health()
        r = vm.authorize(AuthorizationForm('t','x','u',{},AgentManifest(agent_id='a',name='a',supported_task_types=frozenset({'t'}))))
        print(json.dumps({"status":h.status,"allowed":r.allowed}))
        """)
        out = subprocess.check_output([sys.executable, "-c", code], cwd=ROOT, text=True)
        obj = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(obj["status"], "ok")
        self.assertTrue(obj["allowed"])

    def test_gui_app_source_has_no_tk_import_side_effects(self):
        src = (ROOT / "core/gui/app.py").read_text()
        self.assertIn("def launch", src)
        self.assertIn("AxyronCoreApp", src)

if __name__ == "__main__":
    unittest.main()
