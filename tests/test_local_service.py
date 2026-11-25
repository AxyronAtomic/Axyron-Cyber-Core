from __future__ import annotations
import asyncio
import tempfile
import unittest
from pathlib import Path
import threading
from unittest.mock import patch
from core.service.local_api import AssessmentOutboxService, build_assessment_outbox_service, initialize_local_identity_store, initialize_local_state, serve
from core.state.sqlite_store import SQLiteStateStore
from core.contracts import TaskResult, TaskStatus

class LocalServiceSafetyTests(unittest.TestCase):
    def test_service_rejects_non_loopback_bind(self):
        with self.assertRaises(ValueError): serve(host="0.0.0.0", port=0)
    def test_startup_initializes_and_recovers_state_before_serving(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"state"/"axyron.sqlite3"
            store=SQLiteStateStore(path)
            asyncio.run(store.create_if_absent(TaskResult("interrupted",TaskStatus.PENDING)))
            asyncio.run(store.save(TaskResult("interrupted",TaskStatus.RUNNING)))
            store.close()
            recovered=initialize_local_state(path)
            try: self.assertEqual(asyncio.run(recovered.get("interrupted")).status,TaskStatus.FAILED)
            finally: recovered.close()
    def test_service_closes_state_store_after_server_stops(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"state.db"
            class FakeServer:
                def __init__(self,*args,**kwargs): self.closed=False
                def serve_forever(self): return
                def server_close(self): self.closed=True
            with patch("core.service.local_api.ThreadingHTTPServer",FakeServer): serve(port=0,state_db=path)
            self.assertTrue(path.exists())

    def test_assessment_outbox_service_runs_periodically_and_stops(self):
        ticked = threading.Event()
        alerts = []
        class FakeWorker:
            async def run_once(self):
                ticked.set()
                return {"outbox_metrics": {
                    "pending": 2, "due": 1, "delivered": 4,
                    "dead_letter": 1, "oldest_pending_age_seconds": 420.0,
                }}
        service = AssessmentOutboxService(
            FakeWorker(), interval_seconds=1, on_alert=alerts.append,
            alert_oldest_pending_seconds=300,
        )
        service.start()
        self.assertTrue(ticked.wait(2))
        service.stop(timeout=2)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["dead_letter"], 1)
        self.assertNotIn("payload", alerts[0])

    def test_assessment_outbox_service_rejects_invalid_worker_and_interval(self):
        with self.assertRaises(TypeError):
            AssessmentOutboxService(object())
        class FakeWorker:
            async def run_once(self): return {}
        with self.assertRaises(ValueError):
            AssessmentOutboxService(FakeWorker(), interval_seconds=0)


    def test_identity_store_initializes_and_validates_before_service_use(self):
        from core.identity.sqlite_store import SQLiteIdentityStore

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "private" / "identity.sqlite3"
            identities = initialize_local_identity_store(path)
            try:
                self.assertTrue(identities.integrity_check())
            finally:
                identities.close()
            reopened = SQLiteIdentityStore(path)
            try:
                self.assertTrue(reopened.integrity_check())
            finally:
                reopened.close()

    def test_service_opens_and_closes_identity_database(self):
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.sqlite3"
            identity_path = Path(directory) / "identity.sqlite3"

            class FakeServer:
                def __init__(self, *args, **kwargs):
                    self.closed = False
                def serve_forever(self):
                    return
                def server_close(self):
                    self.closed = True

            with patch("core.service.local_api.ThreadingHTTPServer", FakeServer):
                serve(port=0, state_db=state_path, identity_db=identity_path)

            self.assertTrue(identity_path.exists())
            identities = initialize_local_identity_store(identity_path)
            try:
                self.assertTrue(identities.integrity_check())
            finally:
                identities.close()


    def test_service_opens_and_closes_durable_audit_database(self):
        from core.service.local_api import initialize_local_audit_trail

        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.sqlite3"
            identity_path = Path(directory) / "identity.sqlite3"
            audit_path = Path(directory) / "audit.sqlite3"

            class FakeServer:
                def __init__(self, *args, **kwargs):
                    pass
                def serve_forever(self):
                    return
                def server_close(self):
                    pass

            with patch("core.service.local_api.ThreadingHTTPServer", FakeServer):
                serve(port=0, state_db=state_path, identity_db=identity_path, audit_db=audit_path)

            self.assertTrue(audit_path.exists())
            audit = initialize_local_audit_trail(audit_path)
            try:
                self.assertTrue(audit.integrity_check())
                self.assertEqual(audit.events(), ())
            finally:
                audit.close()

    def test_corrupt_identity_database_fails_startup(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "identity.sqlite3"
            path.write_text("not a sqlite database", encoding="utf-8")
            with self.assertRaises(Exception):
                initialize_local_identity_store(path)

if __name__ == "__main__": unittest.main()


    def test_outbox_service_composition_requires_explicit_authenticated_dependencies(self):
        from core.evidence.store import InMemoryEvidenceStore
        from core.identity.models import AuthContext, PrincipalType, SecurityPrincipal
        from security.soc.cases import SQLiteSOCCaseStore

        class FakeAuthorizer:
            def validate_auth_context(self, context, principal_id):
                return context.principal.principal_id == principal_id
            async def authorize(self, task, agent_id, **kwargs):
                from core.policy_engine.decision import PolicyDecision
                return PolicyDecision(True, "test-only")

        with tempfile.TemporaryDirectory() as directory:
            evidence = InMemoryEvidenceStore()
            cases = SQLiteSOCCaseStore(Path(directory) / "soc.db", evidence_store=evidence)
            context = AuthContext.now(
                SecurityPrincipal("principal-local", PrincipalType.LOCAL_USER),
                "test-credential",
            )
            try:
                service = build_assessment_outbox_service(
                    authorizer=FakeAuthorizer(), agent_id="assessment-agent",
                    evidence_store=evidence, case_store=cases,
                    auth_context=context, interval_seconds=5,
                )
                self.assertIsInstance(service, AssessmentOutboxService)
                self.assertIs(service._worker._adapter._auth_context, context)
            finally:
                cases.close()

