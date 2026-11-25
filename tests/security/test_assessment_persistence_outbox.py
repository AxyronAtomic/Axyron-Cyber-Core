from __future__ import annotations


from core.evidence.sqlite_store import SQLiteEvidenceStore
from core.identity.models import AuthContext, PrincipalType, SecurityPrincipal
from core.policy_engine.decision import PolicyDecision
from security.soc.cases import SQLiteSOCCaseStore
from security.vulnerability_assessment.assessment import (
    AssessmentReport, Evidence, VulnerabilityFinding,
)
from security.vulnerability_assessment.persistence import (
    AssessmentOutboxWorker, AssessmentPersistenceAdapter,
)


class AllowAssessmentAuthorizer:
    def validate_auth_context(self, context, principal_id):
        return (
            isinstance(context, AuthContext)
            and context.principal.principal_id == principal_id
            and context.principal.enabled
            and context.credential_id == "test-credential"
        )

    async def authorize(self, task, agent_id, **kwargs):
        return PolicyDecision(True, "test-authorized")


def make_report():
    evidence = Evidence.create(
        source="scanner", reference="scan://asset-1/package-a",
        observed_at="2026-11-25T12:00:00Z", summary="Affected package detected",
    )
    finding = VulnerabilityFinding.create(
        asset_id="asset-1", title="Vulnerable package",
        cve_id="CVE-2026-12345", cvss_score=8.1,
        confidence="high", evidence=(evidence,),
    )
    return AssessmentReport.build(
        assessment_id="assessment-1", principal_id="principal-1",
        authorized_assets=frozenset({"asset-1"}), findings=(finding,),
    )


def make_adapter(evidence_store, case_store):
    context = AuthContext.now(
        SecurityPrincipal("principal-1", PrincipalType.LOCAL_USER),
        "test-credential",
    )
    return AssessmentPersistenceAdapter(
        authorizer=AllowAssessmentAuthorizer(), agent_id="assessment-agent",
        evidence_store=evidence_store, case_store=case_store,
        auth_context=context,
    )


def test_assessment_outbox_completes_and_links_durable_evidence(tmp_path):
    evidence = SQLiteEvidenceStore(tmp_path / "evidence.db")
    cases = SQLiteSOCCaseStore(tmp_path / "soc.db", evidence_store=evidence)
    try:
        import asyncio
        persisted = asyncio.run(make_adapter(evidence, cases).persist(make_report()))
        assert persisted["persisted_findings"] == 1
        assert persisted["pending_deliveries"] == 0
        repeated = asyncio.run(make_adapter(evidence, cases).persist(make_report()))
        assert repeated["persisted_findings"] == 0
        assert repeated["duplicates"] == 1
        stored_cases = cases.list_cases(principal_id="principal-1")
        assert len(stored_cases) == 1
        findings = cases.list_findings(
            case_id=stored_cases[0].case_id, principal_id="principal-1",
        )
        assert len(findings) == 1
        assert len(findings[0].evidence_ids) == 1
        assert len(evidence.list_for_task("assessment-1", principal_id="principal-1")) == 1
        assert cases.list_pending_evidence_deliveries() == ()
        assert cases.verify() and evidence.verify()
    finally:
        cases.close()
        evidence.close()


class FailFindingOnceStore(SQLiteSOCCaseStore):
    def __init__(self, *args, **kwargs):
        self.fail_finding_once = True
        super().__init__(*args, **kwargs)

    def add_finding(self, **kwargs):
        if self.fail_finding_once:
            self.fail_finding_once = False
            raise RuntimeError("injected failure before SOC commit")
        return super().add_finding(**kwargs)


def test_outbox_recovers_after_evidence_append_before_soc_commit(tmp_path):
    evidence_path = tmp_path / "evidence.db"
    soc_path = tmp_path / "soc.db"
    evidence = SQLiteEvidenceStore(evidence_path)
    cases = FailFindingOnceStore(soc_path, evidence_store=evidence)
    try:
        import asyncio
        first = asyncio.run(make_adapter(evidence, cases).persist(make_report()))
        assert first["persisted_findings"] == 0
        assert first["pending_deliveries"] == 1
        assert len(evidence.list_for_task("assessment-1", principal_id="principal-1")) == 1
        assert cases.list_cases(principal_id="principal-1") == ()

        cases.close()
        evidence.close()
        evidence = SQLiteEvidenceStore(evidence_path)
        cases = SQLiteSOCCaseStore(soc_path, evidence_store=evidence)
        recovered = asyncio.run(make_adapter(evidence, cases).drain_pending())
        assert recovered["delivered_findings"] == 1
        assert recovered["pending"] == 0
        assert len(cases.list_cases(principal_id="principal-1")) == 1
        assert len(evidence.list_for_task("assessment-1", principal_id="principal-1")) == 1
    finally:
        cases.close()
        evidence.close()


class FailAcknowledgeOnceStore(SQLiteSOCCaseStore):
    def __init__(self, *args, **kwargs):
        self.fail_ack_once = True
        super().__init__(*args, **kwargs)

    def mark_evidence_delivered(self, *, outbox_id):
        if self.fail_ack_once:
            self.fail_ack_once = False
            raise RuntimeError("injected interruption after SOC commit")
        return super().mark_evidence_delivered(outbox_id=outbox_id)


def test_outbox_retry_after_soc_commit_does_not_duplicate_finding(tmp_path):
    evidence = SQLiteEvidenceStore(tmp_path / "evidence.db")
    cases = FailAcknowledgeOnceStore(tmp_path / "soc.db", evidence_store=evidence)
    try:
        import asyncio
        adapter = make_adapter(evidence, cases)
        first = asyncio.run(adapter.persist(make_report()))
        assert first["pending_deliveries"] == 1
        assert len(cases.list_cases(principal_id="principal-1")) == 1
        retry = asyncio.run(adapter.drain_pending())
        assert retry["duplicates"] == 1
        assert retry["pending"] == 0
        assert len(cases.list_cases(principal_id="principal-1")) == 1
        case = cases.list_cases(principal_id="principal-1")[0]
        assert len(cases.list_findings(
            case_id=case.case_id, principal_id="principal-1",
        )) == 1
    finally:
        cases.close()
        evidence.close()


def test_outbox_worker_respects_and_recovers_expired_principal_lease(tmp_path):
    from datetime import datetime, timedelta, timezone
    import asyncio

    evidence = SQLiteEvidenceStore(tmp_path / "evidence.db")
    cases = SQLiteSOCCaseStore(tmp_path / "soc.db", evidence_store=evidence)
    try:
        adapter = make_adapter(evidence, cases)
        worker = AssessmentOutboxWorker(adapter, lease_seconds=30)
        principal_id = "principal-1"
        source_id = "assessment-evidence-outbox"
        assert cases.acquire_source_lease(
            principal_id=principal_id, source_id=source_id, owner_id="other-worker",
            lease_until=datetime.now(timezone.utc) + timedelta(minutes=2),
        )
        skipped = asyncio.run(worker.run_once())
        assert skipped["skipped"] is True
        assert skipped["reason"] == "lease-held"

        assert cases.acquire_source_lease(
            principal_id=principal_id, source_id=source_id, owner_id="other-worker",
            lease_until=datetime.now(timezone.utc) - timedelta(seconds=1),
        )
        completed = asyncio.run(worker.run_once())
        assert completed["skipped"] is False
        assert completed["principal_id"] == principal_id
        assert completed["pending"] == 0
    finally:
        cases.close()
        evidence.close()


def test_outbox_retry_backoff_and_dead_letter_metrics(tmp_path):
    cases = SQLiteSOCCaseStore(tmp_path / "soc.db")
    try:
        staged = cases.enqueue_evidence_delivery(
            outbox_id="assessment-retry-test", task_id="assessment-retry",
            principal_id="principal-1", payload={"schema": "test"},
        )
        assert staged["status"] == "pending"
        assert len(cases.list_pending_evidence_deliveries()) == 1
        assert cases.record_evidence_delivery_failure(
            outbox_id="assessment-retry-test", error="temporary outage",
            retry_delay_seconds=60, max_attempts=2,
        )
        assert cases.list_pending_evidence_deliveries() == ()
        metrics = cases.evidence_outbox_metrics(principal_id="principal-1")
        assert metrics["pending"] == 1
        assert metrics["due"] == 0
        assert metrics["dead_letter"] == 0

        assert cases.record_evidence_delivery_failure(
            outbox_id="assessment-retry-test", error="retry exhausted",
            retry_delay_seconds=0, max_attempts=2,
        )
        assert cases.list_pending_evidence_deliveries() == ()
        metrics = cases.evidence_outbox_metrics(principal_id="principal-1")
        assert metrics["pending"] == 0
        assert metrics["dead_letter"] == 1
        assert metrics["delivered"] == 0
    finally:
        cases.close()


def test_dead_letter_replay_requires_authorization_and_preserves_retry_history(tmp_path):
    import asyncio

    evidence = SQLiteEvidenceStore(tmp_path / "evidence.db")
    cases = SQLiteSOCCaseStore(tmp_path / "soc.db", evidence_store=evidence)
    try:
        report = make_report()
        outbox_id, payload = AssessmentPersistenceAdapter._outbox_payload(
            report, report.findings[0],
        )
        cases.enqueue_evidence_delivery(
            outbox_id=outbox_id, task_id=report.assessment_id,
            principal_id=report.principal_id, payload=payload,
        )
        assert cases.record_evidence_delivery_failure(
            outbox_id=outbox_id, error="retry budget exhausted",
            retry_delay_seconds=0, max_attempts=1,
        )
        adapter = make_adapter(evidence, cases)
        replay = asyncio.run(adapter.replay_dead_letter(outbox_id=outbox_id))
        assert replay["requeued"] is True
        assert replay["attempts_preserved"] == 1
        metrics = cases.evidence_outbox_metrics(principal_id="principal-1")
        assert metrics["dead_letter"] == 0
        assert metrics["pending"] == 1
        pending = cases.list_pending_evidence_deliveries()
        assert len(pending) == 1
        assert pending[0]["attempts"] == 1
    finally:
        cases.close()
        evidence.close()


def test_dead_letter_replay_denial_keeps_item_quarantined(tmp_path):
    import asyncio
    import pytest

    evidence = SQLiteEvidenceStore(tmp_path / "evidence.db")
    cases = SQLiteSOCCaseStore(tmp_path / "soc.db", evidence_store=evidence)
    try:
        report = make_report()
        outbox_id, payload = AssessmentPersistenceAdapter._outbox_payload(
            report, report.findings[0],
        )
        cases.enqueue_evidence_delivery(
            outbox_id=outbox_id, task_id=report.assessment_id,
            principal_id=report.principal_id, payload=payload,
        )
        cases.record_evidence_delivery_failure(
            outbox_id=outbox_id, error="retry budget exhausted",
            retry_delay_seconds=0, max_attempts=1,
        )
        allowed_adapter = make_adapter(evidence, cases)
        context = allowed_adapter._auth_context

        class DenyReplayAuthorizer(AllowAssessmentAuthorizer):
            async def authorize(self, task, agent_id, **kwargs):
                return PolicyDecision(False, "operator capability missing")

        denied = AssessmentPersistenceAdapter(
            authorizer=DenyReplayAuthorizer(), agent_id="assessment-agent",
            evidence_store=evidence, case_store=cases, auth_context=context,
        )
        with pytest.raises(PermissionError, match="operator capability missing"):
            asyncio.run(denied.replay_dead_letter(outbox_id=outbox_id))
        assert cases.evidence_outbox_metrics(principal_id="principal-1")["dead_letter"] == 1
        assert cases.list_pending_evidence_deliveries() == ()
    finally:
        cases.close()
        evidence.close()


def test_dead_letter_replay_revalidates_identity_after_policy_decision(tmp_path):
    import asyncio
    import pytest

    evidence = SQLiteEvidenceStore(tmp_path / "evidence.db")
    cases = SQLiteSOCCaseStore(tmp_path / "soc.db", evidence_store=evidence)
    try:
        report = make_report()
        outbox_id, payload = AssessmentPersistenceAdapter._outbox_payload(
            report, report.findings[0],
        )
        cases.enqueue_evidence_delivery(
            outbox_id=outbox_id, task_id=report.assessment_id,
            principal_id=report.principal_id, payload=payload,
        )
        cases.record_evidence_delivery_failure(
            outbox_id=outbox_id, error="retry budget exhausted",
            retry_delay_seconds=0, max_attempts=1,
        )
        class RevokesDuringAuthorization(AllowAssessmentAuthorizer):
            def __init__(self):
                self.validations = 0
            def validate_auth_context(self, context, principal_id):
                self.validations += 1
                return self.validations == 1 and super().validate_auth_context(context, principal_id)

        context = make_adapter(evidence, cases)._auth_context
        adapter = AssessmentPersistenceAdapter(
            authorizer=RevokesDuringAuthorization(), agent_id="assessment-agent",
            evidence_store=evidence, case_store=cases, auth_context=context,
        )
        with pytest.raises(PermissionError, match="revoked during authorization"):
            asyncio.run(adapter.replay_dead_letter(outbox_id=outbox_id))
        assert cases.evidence_outbox_metrics(principal_id="principal-1")["dead_letter"] == 1
    finally:
        cases.close()
        evidence.close()



def test_real_security_kernel_denies_dead_letter_replay_without_exact_capability(tmp_path):
    import asyncio
    import pytest

    from core.audit.trail import InMemoryAuditTrail
    from core.contracts import AgentManifest
    from core.identity.store import InMemoryIdentityStore
    from core.permissions.capability import CapabilitySet
    from core.policy_engine.kernel import SecurityKernelAuthorizer

    evidence = SQLiteEvidenceStore(tmp_path / "evidence.db")
    cases = SQLiteSOCCaseStore(tmp_path / "soc.db", evidence_store=evidence)
    try:
        identities = InMemoryIdentityStore()
        principal = SecurityPrincipal("principal-1", PrincipalType.LOCAL_USER)
        identities.register(principal)
        credential = identities.issue_credential(principal.principal_id)
        context = identities.authenticate(credential)
        assert context is not None

        audit = InMemoryAuditTrail()
        kernel = SecurityKernelAuthorizer(
            identities=identities, capabilities=CapabilitySet(), audit=audit,
        )
        manifest = AgentManifest(
            agent_id="assessment-agent", name="Assessment Agent",
            supported_task_types=frozenset({"vulnerability.assessment.dead_letter.replay"}),
        )
        kernel.register_agent(manifest)

        report = make_report()
        outbox_id, payload = AssessmentPersistenceAdapter._outbox_payload(
            report, report.findings[0],
        )
        cases.enqueue_evidence_delivery(
            outbox_id=outbox_id, task_id=report.assessment_id,
            principal_id=report.principal_id, payload=payload,
        )
        cases.record_evidence_delivery_failure(
            outbox_id=outbox_id, error="retry budget exhausted",
            retry_delay_seconds=0, max_attempts=1,
        )
        adapter = AssessmentPersistenceAdapter(
            authorizer=kernel, agent_id="assessment-agent",
            evidence_store=evidence, case_store=cases, auth_context=context,
        )

        with pytest.raises(PermissionError, match="missing-or-invalid-capability"):
            asyncio.run(adapter.replay_dead_letter(outbox_id=outbox_id))

        metrics = cases.evidence_outbox_metrics(principal_id="principal-1")
        assert metrics["dead_letter"] == 1
        assert cases.list_pending_evidence_deliveries() == ()
        decisions = [
            event for event in audit.events()
            if event.event_type == "authorization.decision"
        ]
        assert decisions
        assert decisions[-1].allowed is False
        assert decisions[-1].reason == "missing-or-invalid-capability"
        assert audit.verify()
    finally:
        cases.close()
        evidence.close()
