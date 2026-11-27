import json, tempfile, unittest
from pathlib import Path
from core.platform.contract import encode_inference_request, decode_inference_response
from core.platform.inference import InferenceRequest, InferenceMessage, MessageRole
from core.orchestrator.workflow import WorkflowState, WorkflowPhase
from core.data_curation.models import DataCategory, ApprovalState
from core.data_curation.pipeline import build_curated_record, approve_for_export, sanitize_content
from core.data_curation.manifest import export_manifest
from core.tools.gateway import ToolGateway, ToolExecutionRequest
from integrations.github.adapter import GithubAdapter
from security.specialist_agents.threat_hunting import ThreatHuntingAgent
from security.specialist_agents.red_team import RedTeamAgent
from core.mcp.registry import MCPServerManifest, MCPServerRegistry, mcp_identity_digest
from core.mcp.persistence import save_registry, load_registry


class NewBaselinesTests(unittest.TestCase):
    def test_contract_roundtrip(self):
        req = InferenceRequest(task_id='t', correlation_id='c', messages=(InferenceMessage(MessageRole.USER,'hi'),))
        enc = encode_inference_request(req)
        dec = decode_inference_response({"contract_version":"2026-11-27.v1","request_id":req.request_id,"content":"ok"}, req.request_id)
        self.assertEqual(dec.content, 'ok')
        self.assertEqual(enc['contract_version'], '2026-11-27.v1')

    def test_workflow(self):
        ws = WorkflowState(task_id='t1')
        ws.advance(WorkflowPhase.VALIDATE,'v')
        ws.fail('x')
        self.assertEqual(ws.phase, WorkflowPhase.FAILED)
        self.assertEqual(len(ws.steps), 2)

    def test_curation_sanitizes_and_approves(self):
        rec = build_curated_record(record_id='r1', category=DataCategory.SANITIZED_FINDING, content='password=abc alice@example.com', source='s', provenance='p', license='internal', classification='sanitized', tenant=None)
        self.assertIn('[REDACTED]', rec.content)
        rec2 = approve_for_export(rec, approved=True, reviewer='alice')
        self.assertEqual(rec2.approval, ApprovalState.APPROVED)
        with tempfile.TemporaryDirectory() as d:
            out = export_manifest([rec2], Path(d)/'m.json')
            obj = json.loads(out.read_text())
            self.assertEqual(obj['count'], 1)

    def test_curation_rejects_raw_secret_classification(self):
        with self.assertRaises(ValueError):
            build_curated_record(record_id='r1', category=DataCategory.SANITIZED_FINDING, content='x', source='s', provenance='p', license='internal', classification='secret', tenant=None)

    def test_tool_gateway_audit(self):
        events=[]
        gw = ToolGateway(allow={'safe'}, audit_hook=events.append)
        self.assertTrue(gw.authorize(ToolExecutionRequest('safe',{},'p','t')).allowed)
        self.assertFalse(gw.authorize(ToolExecutionRequest('bad',{},'p','t')).allowed)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[1]['reason'], 'tool not allowlisted')

    def test_integration_scope_validation(self):
        with self.assertRaises(ValueError):
            GithubAdapter(configured=True, scopes=('bad:scope',), credential_ref='ref')
        a = GithubAdapter(configured=True, scopes=('repo:read',), credential_ref='ref')
        self.assertTrue(a.health().ok)

    def test_specialist_agents(self):
        self.assertEqual(ThreatHuntingAgent().run({'target':'x'}).agent, 'threat_hunting')
        self.assertEqual(RedTeamAgent().run({'authorized':False}).confidence, 0.0)

    def test_mcp_registry_persistence_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            reg = MCPServerRegistry()
            digest = mcp_identity_digest(server_id='s1', name='n', version='1', transport='stdio', provenance='local')
            reg.register(MCPServerManifest(server_id='s1', name='n', version='1', transport='stdio', identity_digest=digest, provenance='local'))
            reg.revoke('s1')
            path = Path(d)/'mcp.json'
            save_registry(reg, path)
            loaded = load_registry(path)
            self.assertFalse(loaded.get('s1').manifest.enabled)
