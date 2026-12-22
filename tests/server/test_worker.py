"""Worker integration: queue claim, isolated execution, settlement, cancel."""
from __future__ import annotations

import dataclasses
import io
import json
import os
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from core.server.app import ServerApp
from core.server.config import ServerConfigError, ServerSettings
from core.server.isolation import IsolationError, make_sandbox
from core.server.worker import JobWorker

from tests.server.support import (
    entitlement_token,
    make_keypair,
    make_settings,
    settings_env,
    write_keystore,
)

AGENT = "agent.python_engineering_agent"
SKILL = "skill.python_engineering.type_safety"


def make_zip(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


class WorkerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        private, public = make_keypair()
        self.private = private
        self.settings = make_settings(
            self.root,
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(
                write_keystore(self.root / "keys.json", public)),
            AXYRON_SERVER_JOB_LEASE_SECONDS="60",
            AXYRON_SERVER_JOB_TIMEOUT_SECONDS="120",
        )
        self.app = ServerApp(self.settings)
        self.tenant = self.app.auth.create_tenant("Worker Tenant")
        self.user = self.app.auth.create_local_user(
            tenant_id=self.tenant, email="worker@example.com",
            display_name="Worker", password="correct horse battery staple",
            role="owner",
        )
        self.entitlement = self.app.entitlements.ingest(
            entitlement_token(self.private, tenant_id=self.tenant,
                              plan_id="business_plus", agents=[AGENT]),
            expected_tenant_id=self.tenant,
        )
        self.worker = JobWorker(
            self.settings, database=self.app.db, store=self.app.store,
            artifacts=self.app.artifacts,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def submit(self, *, files: dict[str, str] | None = None,
               target: str = ".", key: str = "worker-key-1") -> dict:
        content = make_zip(files or {
            "app.py": "def add(a: int, b: int) -> int:\n    return a + b\n",
            "tests/test_app.py": "from app import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
        })
        stored = self.app.artifacts.save_bytes(
            self.tenant, content, max_bytes=self.settings.upload_max_bytes)
        artifact_id = self.app.store.register_artifact(
            tenant_id=self.tenant, job_id=None, kind="project",
            storage_key=stored.storage_key, filename="project.zip",
            size_bytes=stored.size_bytes, sha256=stored.sha256,
            media_type="application/zip",
        )
        job, created = self.app.store.admit_job(
            tenant_id=self.tenant, user_id=self.user,
            entitlement=self.entitlement, agent_id=AGENT, skill_id=SKILL,
            mode="analyze", target=target, params={},
            input_artifact_id=artifact_id, idempotency_key=key,
            request_hash=f"hash-{key}", approval_required=False,
        )
        self.assertTrue(created)
        return job

    def reservation(self, job_id: str) -> dict:
        row = self.app.store.reservation_for_job(self.tenant, job_id)
        self.assertIsNotNone(row)
        return row  # type: ignore[return-value]


class WorkerExecutionTests(WorkerTestCase):
    def test_analysis_succeeds_and_settles_exactly_once(self) -> None:
        job = self.submit()
        self.assertTrue(self.worker.run_once())

        finished = self.app.store.get_job(self.tenant, job["id"])
        self.assertIsNotNone(finished)
        assert finished is not None
        self.assertEqual(finished["status"], "succeeded", finished)
        self.assertEqual(finished["worker_id"], self.worker.worker_id)
        self.assertIsNone(finished["lease_expires_at"])
        self.assertIsNotNone(finished["result_artifact_id"])

        reservation = self.reservation(job["id"])
        self.assertEqual(reservation["status"], "committed")
        self.assertEqual(reservation["outcome"], "completed")
        self.assertFalse(self.app.store.settle(reservation["id"], "completed"))
        self.assertFalse(self.app.store.finish_job(
            worker_id=self.worker.worker_id, job_id=job["id"], status="failed",
            settle_outcome="failed"))

        artifact = self.app.store.get_artifact(self.tenant, finished["result_artifact_id"])
        self.assertIsNotNone(artifact)
        self.assertEqual(artifact["kind"], "result")
        raw = self.app.artifacts.read_bytes(
            self.tenant, artifact["storage_key"],
            max_bytes=self.settings.max_agent_output_bytes)
        payload = json.loads(raw)
        self.assertEqual(payload["status"], "succeeded")
        self.assertIn("output", payload)

        events = [event["event_type"] for event in
                  self.app.store.job_events(self.tenant, job["id"])]
        self.assertIn("job.started", events)
        self.assertIn("job.succeeded", events)
        self.assertEqual(events.count("job.succeeded"), 1)

        workspace = self.app.artifacts.workspace_root() / job["id"]
        self.assertFalse(workspace.exists())

    def test_invalid_target_fails_and_charges_the_reservation(self) -> None:
        job = self.submit(target="missing-directory")
        self.assertTrue(self.worker.run_once())

        finished = self.app.store.get_job(self.tenant, job["id"])
        assert finished is not None
        self.assertEqual(finished["status"], "failed")
        self.assertTrue(finished["error_code"])
        reservation = self.reservation(job["id"])
        self.assertEqual(reservation["status"], "committed")
        self.assertEqual(reservation["outcome"], "failed")

    def test_cancelled_before_launch_is_settled_as_canceled(self) -> None:
        job = self.submit()
        claimed = self.app.store.claim_job(
            self.worker.worker_id, lease_seconds=self.settings.job_lease_seconds)
        assert claimed is not None
        self.app.store.request_cancel(self.tenant, self.user, job["id"])

        self.worker.execute(claimed)

        finished = self.app.store.get_job(self.tenant, job["id"])
        assert finished is not None
        self.assertEqual(finished["status"], "cancelled")
        self.assertIsNone(finished["result_artifact_id"])
        reservation = self.reservation(job["id"])
        self.assertEqual(reservation["status"], "committed")
        self.assertEqual(reservation["outcome"], "canceled")

    def test_worker_never_claims_when_queue_is_empty(self) -> None:
        self.assertFalse(self.worker.run_once())


class WorkerDatabaseStorageTests(WorkerTestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        backend_root = self.root / "database-backend"
        backend_root.mkdir()
        private, public = make_keypair()
        self.private = private
        self.settings = make_settings(
            backend_root,
            AXYRON_SERVER_ARTIFACT_BACKEND="database",
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(
                write_keystore(backend_root / "keys.json", public)),
            AXYRON_SERVER_JOB_LEASE_SECONDS="60",
            AXYRON_SERVER_JOB_TIMEOUT_SECONDS="120",
        )
        self.app = ServerApp(self.settings)
        self.tenant = self.app.auth.create_tenant("Worker DB Tenant")
        self.user = self.app.auth.create_local_user(
            tenant_id=self.tenant, email="workerdb@example.com",
            display_name="Worker DB", password="correct horse battery staple",
            role="owner",
        )
        self.entitlement = self.app.entitlements.ingest(
            entitlement_token(self.private, tenant_id=self.tenant,
                              plan_id="business_plus", agents=[AGENT]),
            expected_tenant_id=self.tenant,
        )
        self.worker = JobWorker(
            self.settings, database=self.app.db, store=self.app.store,
            artifacts=self.app.artifacts,
        )

    def test_artifacts_and_results_are_persisted_in_database(self) -> None:
        self.assertEqual(self.app.artifacts.backend, "database")
        job = self.submit(key="db-worker-key-1")
        self.assertTrue(self.worker.run_once())

        finished = self.app.store.get_job(self.tenant, job["id"])
        assert finished is not None
        self.assertEqual(finished["status"], "succeeded", finished)
        artifact = self.app.store.get_artifact(self.tenant, finished["result_artifact_id"])
        assert artifact is not None
        raw = self.app.artifacts.read_bytes(
            self.tenant, artifact["storage_key"],
            max_bytes=self.settings.max_agent_output_bytes)
        self.assertEqual(json.loads(raw)["status"], "succeeded")
        rows = self.app.db.query_all("SELECT storage_key FROM artifact_objects")
        self.assertEqual(len(rows), 2)
        self.assertFalse((self.settings.artifact_root / "tenants").exists())


class WorkerIsolationTests(WorkerTestCase):
    def test_restricted_process_refuses_execution_as_root_when_required(self) -> None:
        if os.geteuid() != 0:
            self.skipTest("requires root to prove the refusal")
        settings = dataclasses.replace(
            self.settings, require_nonroot_worker=True, isolation_backend="restricted-process")
        worker = JobWorker(settings, database=self.app.db, store=self.app.store,
                           artifacts=self.app.artifacts)
        with self.assertRaises(IsolationError):
            worker.attest()

    def test_production_requires_the_verified_sandbox(self) -> None:
        env = settings_env(
            self.root,
            AXYRON_SERVER_ENV="production",
            AXYRON_SERVER_AUTH_MODE="platform",
            AXYRON_SERVER_DATABASE_URL="postgresql://u:p@db/axyron?sslmode=require",
            AXYRON_SERVER_PUBLIC_BASE_URL="https://core.example.com",
            AXYRON_PLATFORM_BASE_URL="https://api.example.com",
            AXYRON_PLATFORM_ENTITLEMENT_URL="https://api.example.com/entitlements",
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(self.root / "keys.json"),
        )
        with self.assertRaises(ServerConfigError):
            ServerSettings.from_env({**env, "AXYRON_SERVER_ISOLATION_BACKEND": "restricted-process"})
        settings = ServerSettings.from_env(
            {**env, "AXYRON_SERVER_ISOLATION_BACKEND": "bwrap"})
        self.assertEqual(settings.isolation_backend, "bwrap")
        self.assertTrue(make_sandbox(settings).verified)


if __name__ == "__main__":
    unittest.main()
