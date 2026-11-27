"""End-to-end boundary tests for orchestrator-to-SOC ingestion."""
import tempfile
import unittest
from pathlib import Path

from core.audit import InMemoryAuditTrail
from core.contracts import AgentManifest, TaskRequest
from core.event_bus import EventBus
from core.identity import InMemoryIdentityStore, PrincipalType, SecurityPrincipal
from core.permissions import Capability, CapabilitySet
from core.policy_engine.kernel import SecurityKernelAuthorizer
from core.orchestrator.engine import Orchestrator
from core.state.store import InMemoryStateStore
from core.evidence import InMemoryEvidenceStore, InMemoryExecutionReceiptStore
from security.soc import SQLiteSOCCaseStore, SOCTriageEngine


class FindingAgent:
    manifest = AgentManifest("finding-agent", "Finding Agent", frozenset({"soc.scan"}))

    def __init__(self):
        self.executions = 0

    async def execute(self, task):
        self.executions += 1
        return {"findings": [{
            "title": "Unexpected listener",
            "description": "TCP endpoint requires analyst review",
            "severity": "high",
            "confidence": 0.93,
            "asset": task.target,
            "category": "network",
        }]}


class OrchestratorSOCTriageTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.evidence = InMemoryEvidenceStore()
        self.receipts = InMemoryExecutionReceiptStore()
        self.cases = SQLiteSOCCaseStore(
            Path(self.temp.name) / "soc.sqlite3",
            evidence_store=self.evidence,
            receipt_store=self.receipts,
        )
        self.triage = SOCTriageEngine(self.cases)
        self.identities = InMemoryIdentityStore()
        self.alice = SecurityPrincipal("alice", PrincipalType.LOCAL_USER)
        self.bob = SecurityPrincipal("bob", PrincipalType.LOCAL_USER)
        self.identities.register(self.alice)
        self.identities.register(self.bob)
        self.alice_credential = self.identities.issue_credential("alice")
        self.bob_credential = self.identities.issue_credential("bob")
        self.alice_context = self.identities.authenticate(self.alice_credential)
        self.bob_context = self.identities.authenticate(self.bob_credential)
        self.capabilities = CapabilitySet()
        self.capabilities.grant(Capability(
            "soc-scan-cap", "alice", "task.execute", "task:soc.scan:host-01"
        ))
        self.authorizer = SecurityKernelAuthorizer(
            identities=self.identities,
            capabilities=self.capabilities,
            audit=InMemoryAuditTrail(),
        )
        self.events = EventBus()
        self.agent = FindingAgent()
        self.orchestrator = Orchestrator(
            authorizer=self.authorizer,
            state=InMemoryStateStore(),
            events=self.events,
            soc_triage=self.triage,
        )
        self.orchestrator.register(self.agent)

    def tearDown(self):
        self.cases.close()
        self.temp.cleanup()

    async def test_successful_task_ingests_findings_under_authenticated_principal(self):
        result = await self.orchestrator.submit(
            TaskRequest("soc.scan", "host-01", "alice"),
            auth_context=self.alice_context,
        )
        self.assertEqual(result.status.value, "succeeded")
        self.assertEqual(self.agent.executions, 1)
        cases = self.cases.list_cases(principal_id="alice")
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0].task_id, result.task_id)
        findings = self.cases.list_findings(
            case_id=cases[0].case_id, principal_id="alice"
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity.value, "high")
        self.assertTrue(self.cases.verify())

    async def test_missing_authenticated_context_fails_closed_before_ingestion(self):
        result = await self.orchestrator.submit(
            TaskRequest("soc.scan", "host-01", "alice")
        )
        self.assertEqual(result.status.value, "failed")
        self.assertIn("authenticated context", result.error)
        self.assertEqual(self.agent.executions, 0)
        self.assertEqual(self.cases.list_cases(principal_id="alice"), ())

    async def test_context_for_another_principal_cannot_own_findings(self):
        result = await self.orchestrator.submit(
            TaskRequest("soc.scan", "host-01", "alice"),
            auth_context=self.bob_context,
        )
        self.assertEqual(result.status.value, "failed")
        self.assertEqual(self.agent.executions, 0)
        self.assertEqual(self.cases.list_cases(principal_id="alice"), ())
        self.assertEqual(self.cases.list_cases(principal_id="bob"), ())


if __name__ == "__main__":
    unittest.main()
