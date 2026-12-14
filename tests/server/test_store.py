"""Atomic quota admission, settlement, queue claiming, and tenant scoping."""
from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from core.server.entitlements import EntitlementService
from core.server.store import QuotaExceeded, Store, StoreError

from tests.server.support import entitlement_token, make_db, make_keypair, make_settings, write_keystore

AGENT = "agent.python_engineering_agent"
SKILL = "skill.python_engineering.type_safety"


class StoreTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.settings = make_settings(self.root)
        self.db = make_db(self.root)
        self.store = Store(self.db)
        self.private, public = make_keypair()
        self.keystore = write_keystore(self.root / "keys.json", public)
        self.entitlements = EntitlementService(
            self.db, keys_path=str(self.keystore), platform_client=None,
        )
        self.tenant_id = "tenant-1"
        self.user_id = "user-1"
        self.other_tenant = "tenant-2"
        self.other_user = "user-2"
        for tenant, user in (
            (self.tenant_id, self.user_id), (self.other_tenant, self.other_user),
        ):
            self.db.execute(
                "INSERT INTO tenants(id,name,platform_account_id,status,created_at) VALUES(?,?,?,?,?)",
                (tenant, f"Name {tenant}", f"acct-{tenant}", "active", "2026-01-01T00:00:00+00:00"),
            )
            self.db.execute(
                """INSERT INTO local_users(id,tenant_id,email,display_name,password_hash,
                   role,status,created_at) VALUES(?,?,?,?,?,?,?,?)""",
                (user, tenant, f"{user}@example.com", user, "!unused", "owner", "active",
                 "2026-01-01T00:00:00+00:00"),
            )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def entitlement(self, tenant_id: str | None = None, **kwargs):
        tenant = tenant_id or self.tenant_id
        token = entitlement_token(self.private, tenant_id=tenant, **kwargs)
        return self.entitlements.ingest(token, expected_tenant_id=tenant)

    def admit(self, *, tenant_id: str | None = None, user_id: str | None = None,
              key: str = "key-1", request_hash: str = "hash-1", approval: bool = False,
              entitlement=None, **kwargs):
        return self.store.admit_job(
            tenant_id=tenant_id or self.tenant_id,
            user_id=user_id or self.user_id,
            entitlement=entitlement or self.entitlement(tenant_id=tenant_id),
            agent_id=AGENT, skill_id=SKILL, mode="analyze",
            target="project", params={}, input_artifact_id=None,
            idempotency_key=key, request_hash=request_hash,
            approval_required=approval, **kwargs,
        )


class AdmissionTests(StoreTestBase):
    def test_admit_creates_queued_job_and_reserved_usage(self) -> None:
        job, created = self.admit()
        self.assertTrue(created)
        self.assertEqual(job["status"], "queued")
        self.assertEqual(job["tenant_id"], self.tenant_id)
        reservation = self.store.reservation_for_job(self.tenant_id, job["id"])
        self.assertEqual(reservation["status"], "reserved")
        self.assertEqual(reservation["period"], self.entitlement().period_key())
        events = self.store.job_events(self.tenant_id, job["id"])
        self.assertEqual([e["event_type"] for e in events], ["job.created"])

    def test_duplicate_idempotency_key_returns_original_without_charging(self) -> None:
        first, created = self.admit()
        second, created_again = self.admit()
        self.assertTrue(created)
        self.assertFalse(created_again)
        self.assertEqual(first["id"], second["id"])
        count = self.db.query_one(
            "SELECT COUNT(*) AS total FROM usage_reservations WHERE tenant_id=?", (self.tenant_id,))
        self.assertEqual(count["total"], 1)

    def test_reused_idempotency_key_with_different_request_is_rejected(self) -> None:
        self.admit()
        with self.assertRaises(StoreError) as ctx:
            self.admit(request_hash="different-hash")
        self.assertEqual(ctx.exception.code, "idempotency-key-reused")

    def test_monthly_quota_is_enforced(self) -> None:
        entitlement = self.entitlement(limits={"executions_per_month": 1})
        self.admit(key="a", request_hash="ha", entitlement=entitlement)
        with self.assertRaises(QuotaExceeded) as ctx:
            self.admit(key="b", request_hash="hb", entitlement=entitlement)
        self.assertEqual(ctx.exception.code, "monthly-execution-quota-exceeded")
        self.assertIsNotNone(ctx.exception.reset_at)

    def test_concurrent_quota_is_enforced_and_released(self) -> None:
        entitlement = self.entitlement(limits={"concurrent_jobs": 1})
        first, _ = self.admit(key="a", request_hash="ha", entitlement=entitlement)
        with self.assertRaises(QuotaExceeded) as ctx:
            self.admit(key="b", request_hash="hb", entitlement=entitlement)
        self.assertEqual(ctx.exception.code, "concurrent-job-quota-exceeded")
        reservation = self.store.reservation_for_job(self.tenant_id, first["id"])
        self.assertTrue(self.store.release(reservation["id"]))
        self.admit(key="c", request_hash="hc", entitlement=entitlement)

    def test_settlement_happens_once_and_release_after_start_is_refused(self) -> None:
        job, _ = self.admit()
        reservation = self.store.reservation_for_job(self.tenant_id, job["id"])
        self.assertTrue(self.store.settle(reservation["id"], "completed"))
        self.assertFalse(self.store.settle(reservation["id"], "failed"))
        self.assertFalse(self.store.release(reservation["id"]))
        row = self.store.reservation_for_job(self.tenant_id, job["id"])
        self.assertEqual(row["status"], "committed")
        self.assertEqual(row["outcome"], "completed")

    def test_invalid_settlement_outcome_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.store.settle("any-id", "almost-done")

    def test_entitlement_must_be_active_for_admission(self) -> None:
        entitlement = self.entitlement(status="expired")
        with self.assertRaises(Exception):
            self.admit(key="late", request_hash="h", entitlement=entitlement)

    def test_approval_required_job_is_not_queued(self) -> None:
        job, _ = self.admit(approval=True)
        self.assertEqual(job["status"], "pending_approval")
        self.assertTrue(job["approval_id"])
        approval = self.store.get_approval(self.tenant_id, job["approval_id"])
        self.assertEqual(approval["status"], "pending")
        self.assertIsNone(job["queued_at"])


class WorkerQueueTests(StoreTestBase):
    def test_claim_marks_running_and_starts_reservation(self) -> None:
        job, _ = self.admit()
        claimed = self.store.claim_job("worker-1", lease_seconds=60)
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed["id"], job["id"])
        self.assertEqual(claimed["status"], "running")
        self.assertEqual(claimed["worker_id"], "worker-1")
        self.assertEqual(claimed["attempts"], 1)
        reservation = self.store.reservation_for_job(self.tenant_id, job["id"])
        self.assertEqual(reservation["status"], "started")

    def test_claim_returns_none_when_queue_empty(self) -> None:
        self.assertIsNone(self.store.claim_job("worker-1", lease_seconds=60))

    def test_heartbeat_only_for_owning_worker(self) -> None:
        job, _ = self.admit()
        self.store.claim_job("worker-1", lease_seconds=60)
        self.assertFalse(self.store.heartbeat("worker-2", job["id"], lease_seconds=60))
        self.assertTrue(self.store.heartbeat("worker-1", job["id"], lease_seconds=60))

    def test_finish_job_requires_running_owner(self) -> None:
        job, _ = self.admit()
        self.assertFalse(self.store.finish_job(
            worker_id="worker-1", job_id=job["id"], status="succeeded"))
        self.store.claim_job("worker-1", lease_seconds=60)
        self.assertTrue(self.store.finish_job(
            worker_id="worker-1", job_id=job["id"], status="succeeded"))
        finished = self.store.get_job(self.tenant_id, job["id"])
        self.assertEqual(finished["status"], "succeeded")
        self.assertIsNotNone(finished["finished_at"])
        self.assertFalse(self.store.finish_job(
            worker_id="worker-1", job_id=job["id"], status="failed"))

    def test_invalid_terminal_status_is_rejected(self) -> None:
        job, _ = self.admit()
        self.store.claim_job("worker-1", lease_seconds=60)
        with self.assertRaises(ValueError):
            self.store.finish_job(worker_id="worker-1", job_id=job["id"], status="exploded")

    def test_expired_lease_is_recovered_and_settled(self) -> None:
        job, _ = self.admit()
        self.store.claim_job("worker-1", lease_seconds=30)
        self.db.execute(
            "UPDATE jobs SET lease_expires_at=? WHERE id=?",
            ((datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat(), job["id"]),
        )
        self.store.claim_job("worker-2", lease_seconds=30)
        recovered = self.store.get_job(self.tenant_id, job["id"])
        self.assertEqual(recovered["status"], "failed")
        self.assertEqual(recovered["error_code"], "worker-lease-expired")
        reservation = self.store.reservation_for_job(self.tenant_id, job["id"])
        self.assertEqual(reservation["status"], "committed")
        self.assertEqual(reservation["outcome"], "failed")


class CancellationTests(StoreTestBase):
    def test_cancel_queued_job_releases_reservation(self) -> None:
        job, _ = self.admit()
        cancelled = self.store.request_cancel(self.tenant_id, self.user_id, job["id"])
        self.assertEqual(cancelled["status"], "cancelled")
        reservation = self.store.reservation_for_job(self.tenant_id, job["id"])
        self.assertEqual(reservation["status"], "released")

    def test_cancel_running_job_only_flags(self) -> None:
        job, _ = self.admit()
        self.store.claim_job("worker-1", lease_seconds=60)
        cancelled = self.store.request_cancel(self.tenant_id, self.user_id, job["id"])
        self.assertEqual(cancelled["status"], "running")
        self.assertTrue(self.store.job_cancel_requested(job["id"]))

    def test_cancel_terminal_job_is_refused(self) -> None:
        job, _ = self.admit()
        self.store.claim_job("worker-1", lease_seconds=60)
        self.store.finish_job(worker_id="worker-1", job_id=job["id"], status="succeeded")
        with self.assertRaises(StoreError):
            self.store.request_cancel(self.tenant_id, self.user_id, job["id"])

    def test_cancel_pending_approval_job_expires_approval(self) -> None:
        job, _ = self.admit(approval=True)
        self.store.request_cancel(self.tenant_id, self.user_id, job["id"])
        approval = self.store.get_approval(self.tenant_id, job["approval_id"])
        self.assertEqual(approval["status"], "expired")


class ApprovalTests(StoreTestBase):
    def test_self_approval_is_forbidden(self) -> None:
        job, _ = self.admit(approval=True)
        with self.assertRaises(StoreError) as ctx:
            self.store.decide_approval(
                tenant_id=self.tenant_id, approver_id=self.user_id,
                approval_id=job["approval_id"], approved=True, reason="looks fine",
            )
        self.assertEqual(ctx.exception.code, "self-approval-forbidden")

    def test_approval_by_colleague_queues_job(self) -> None:
        job, _ = self.admit(approval=True)
        decided = self.store.decide_approval(
            tenant_id=self.tenant_id, approver_id="user-3",
            approval_id=job["approval_id"], approved=True, reason="reviewed scope",
        )
        self.assertEqual(decided["status"], "consumed")
        queued = self.store.get_job(self.tenant_id, job["id"])
        self.assertEqual(queued["status"], "queued")
        consumed = self.store.get_approval(self.tenant_id, job["approval_id"])
        self.assertEqual(consumed["status"], "consumed")

    def test_rejection_cancels_and_releases(self) -> None:
        job, _ = self.admit(approval=True)
        self.store.decide_approval(
            tenant_id=self.tenant_id, approver_id="user-3",
            approval_id=job["approval_id"], approved=False, reason="too risky",
        )
        cancelled = self.store.get_job(self.tenant_id, job["id"])
        self.assertEqual(cancelled["status"], "cancelled")
        self.assertEqual(cancelled["error_code"], "approval-rejected")
        reservation = self.store.reservation_for_job(self.tenant_id, job["id"])
        self.assertEqual(reservation["status"], "released")

    def test_approval_requires_a_reason(self) -> None:
        job, _ = self.admit(approval=True)
        with self.assertRaises(StoreError):
            self.store.decide_approval(
                tenant_id=self.tenant_id, approver_id="user-3",
                approval_id=job["approval_id"], approved=True, reason="",
            )

    def test_second_decision_is_refused(self) -> None:
        job, _ = self.admit(approval=True)
        self.store.decide_approval(
            tenant_id=self.tenant_id, approver_id="user-3",
            approval_id=job["approval_id"], approved=True, reason="reviewed scope",
        )
        with self.assertRaises(StoreError):
            self.store.decide_approval(
                tenant_id=self.tenant_id, approver_id="user-3",
                approval_id=job["approval_id"], approved=False, reason="changed mind",
            )


class TenantIsolationTests(StoreTestBase):
    def test_jobs_are_invisible_across_tenants(self) -> None:
        job, _ = self.admit()
        self.assertIsNone(self.store.get_job(self.other_tenant, job["id"]))
        self.assertEqual(self.store.list_jobs(self.other_tenant), [])
        self.assertEqual(len(self.store.list_jobs(self.tenant_id)), 1)

    def test_cancel_across_tenants_is_not_found(self) -> None:
        job, _ = self.admit()
        with self.assertRaises(StoreError) as ctx:
            self.store.request_cancel(self.other_tenant, self.other_user, job["id"])
        self.assertEqual(ctx.exception.code, "job-not-found")

    def test_same_idempotency_key_is_independent_per_tenant(self) -> None:
        first, _ = self.admit(key="shared", request_hash="h")
        second, created = self.admit(
            tenant_id=self.other_tenant, user_id=self.other_user,
            key="shared", request_hash="h",
        )
        self.assertTrue(created)
        self.assertNotEqual(first["id"], second["id"])

    def test_artifacts_are_tenant_scoped(self) -> None:
        artifact_id = self.store.register_artifact(
            tenant_id=self.tenant_id, job_id=None, kind="result",
            storage_key="abc", filename="result.json", size_bytes=10,
            sha256="0" * 64, media_type="application/json",
        )
        self.assertIsNone(self.store.get_artifact(self.other_tenant, artifact_id))
        self.assertIsNotNone(self.store.get_artifact(self.tenant_id, artifact_id))
        self.assertEqual(self.store.list_artifacts(self.other_tenant), [])

    def test_approvals_are_tenant_scoped(self) -> None:
        job, _ = self.admit(approval=True)
        self.assertEqual(self.store.list_approvals(self.other_tenant), [])
        self.assertIsNone(self.store.get_approval(self.other_tenant, job["approval_id"]))


class UsageTests(StoreTestBase):
    def test_usage_snapshot_counts_states(self) -> None:
        entitlement = self.entitlement()
        first, _ = self.admit(key="a", request_hash="ha", entitlement=entitlement)
        self.admit(key="b", request_hash="hb", entitlement=entitlement)
        self.store.claim_job("worker-1", lease_seconds=60)
        snapshot = self.store.usage_snapshot(self.tenant_id, entitlement)
        self.assertEqual(snapshot["executions_in_flight"], 2)
        self.assertEqual(snapshot["executions_started"], 1)
        self.assertEqual(snapshot["executions_used"], 0)
        self.assertIsNone(snapshot["credits"])
        self.assertEqual(snapshot["credits_authority"], "platform")

    def test_list_jobs_filters(self) -> None:
        self.admit(key="a", request_hash="ha")
        self.admit(key="b", request_hash="hb", approval=True)
        self.assertEqual(len(self.store.list_jobs(self.tenant_id, status="queued")), 1)
        self.assertEqual(len(self.store.list_jobs(self.tenant_id, status="pending_approval")), 1)
        self.assertEqual(len(self.store.list_jobs(self.tenant_id, user_id=self.other_user)), 0)


if __name__ == "__main__":
    unittest.main()
