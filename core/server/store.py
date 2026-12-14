"""Tenant-scoped repositories for jobs, quotas, approvals, and artifacts.

Every method takes the tenant id derived from the authenticated principal and
includes it in the SQL predicate. Object ids alone never authorize access.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from uuid import uuid4

from core.server.db import Database
from core.server.entitlements import Entitlement


class StoreError(RuntimeError):
    def __init__(self, code: str, *, status: int = 400, detail: str | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.status = status
        self.detail = detail


class QuotaExceeded(StoreError):
    def __init__(self, code: str, *, reset_at: str | None = None) -> None:
        super().__init__(code, status=429, detail=reset_at)
        self.reset_at = reset_at


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime | None = None) -> str:
    return (value or _now()).astimezone(timezone.utc).isoformat()


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _loads(value: str | None, default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


_JOB_COLUMNS = (
    "id,tenant_id,user_id,agent_id,skill_id,mode,status,target,input_artifact_id,"
    "params_json,error_code,error_detail,result_artifact_id,created_at,queued_at,"
    "started_at,finished_at,lease_expires_at,worker_id,cancel_requested,attempts,"
    "idempotency_key,approval_id"
)


def _job(row: Any) -> dict[str, Any]:
    item = dict(row)
    item["params"] = _loads(item.pop("params_json", None), {})
    item["cancel_requested"] = bool(item.get("cancel_requested"))
    return item


class Store:
    def __init__(self, database: Database) -> None:
        self.db = database

    # -- admission ------------------------------------------------------
    def admit_job(
        self,
        *,
        tenant_id: str,
        user_id: str,
        entitlement: Entitlement,
        agent_id: str,
        skill_id: str,
        mode: str,
        target: str,
        params: dict[str, Any],
        input_artifact_id: str | None,
        idempotency_key: str,
        request_hash: str,
        approval_required: bool,
        now: datetime | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Atomically reserve quota and persist a job.

        Returns ``(job, created)``. A duplicate idempotency key returns the
        original job without charging again. The reservation is committed in
        the same transaction as the job row.
        """
        current = now or _now()
        entitlement.require_active(int(current.timestamp()))
        period = entitlement.period_key()
        limits = dict(entitlement.limits)
        with self.db.transaction(immediate=True) as tx:
            existing = tx.query_one(
                f"SELECT {_JOB_COLUMNS},request_hash FROM jobs WHERE tenant_id=? AND idempotency_key=?",
                (tenant_id, idempotency_key),
            )
            if existing is not None:
                if existing["request_hash"] != request_hash:
                    raise StoreError("idempotency-key-reused", status=409)
                return _job(existing), False

            monthly = tx.query_one(
                """SELECT COUNT(*) AS total FROM usage_reservations
                   WHERE tenant_id=? AND period=? AND status IN ('reserved','started','committed')""",
                (tenant_id, period),
            )
            concurrent = tx.query_one(
                """SELECT COUNT(*) AS total FROM usage_reservations
                   WHERE tenant_id=? AND status IN ('reserved','started')""",
                (tenant_id,),
            )
            used = int(monthly["total"]) if monthly else 0
            active = int(concurrent["total"]) if concurrent else 0
            if used >= limits["executions_per_month"]:
                raise QuotaExceeded(
                    "monthly-execution-quota-exceeded",
                    reset_at=datetime.fromtimestamp(entitlement.period_end, tz=timezone.utc).isoformat(),
                )
            if active >= limits["concurrent_jobs"]:
                raise QuotaExceeded("concurrent-job-quota-exceeded")

            reservation_id = str(uuid4())
            tx.execute(
                """INSERT INTO usage_reservations(id,tenant_id,user_id,job_id,idempotency_key,
                   plan_id,period,status,limits_json,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (reservation_id, tenant_id, user_id, "__pending__", idempotency_key,
                 entitlement.plan_id, period, "reserved", _json(limits), _iso(current)),
            )
            job_id = str(uuid4())
            status = "pending_approval" if approval_required else "queued"
            approval_id = None
            if approval_required:
                approval_id = str(uuid4())
                tx.execute(
                    """INSERT INTO approvals(id,tenant_id,user_id,job_id,action,resource,
                       risk_level,status,requested_at,expires_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    (approval_id, tenant_id, user_id, job_id, "job.execute",
                     f"agent:{agent_id}:{target}", "high", "pending",
                     _iso(current), _iso(current + timedelta(hours=24))),
                )
            tx.execute(
                """INSERT INTO jobs(id,tenant_id,user_id,agent_id,skill_id,mode,status,target,
                   input_artifact_id,params_json,created_at,queued_at,idempotency_key,
                   request_hash,approval_id)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (job_id, tenant_id, user_id, agent_id, skill_id, mode, status, target,
                 input_artifact_id, _json(params), _iso(current),
                 _iso(current) if status == "queued" else None,
                 idempotency_key, request_hash, approval_id),
            )
            tx.execute("UPDATE usage_reservations SET job_id=? WHERE id=?", (job_id, reservation_id))
            self._event(tx, tenant_id, job_id, "job.created", {
                "status": status, "agent_id": agent_id, "skill_id": skill_id,
                "mode": mode, "approval_required": approval_required,
            })
            row = tx.query_one(f"SELECT {_JOB_COLUMNS} FROM jobs WHERE id=?", (job_id,))
            return _job(row), True

    # -- quota lifecycle ------------------------------------------------
    def reservation_for_job(self, tenant_id: str, job_id: str) -> dict[str, Any] | None:
        row = self.db.query_one(
            "SELECT * FROM usage_reservations WHERE tenant_id=? AND job_id=?",
            (tenant_id, job_id),
        )
        return dict(row) if row else None

    def mark_started(self, reservation_id: str) -> None:
        self.db.execute(
            """UPDATE usage_reservations SET status='started',started_at=?
               WHERE id=? AND status='reserved'""",
            (_iso(), reservation_id),
        )

    def settle(self, reservation_id: str, outcome: str) -> bool:
        if outcome not in {"completed", "failed", "canceled"}:
            raise ValueError("invalid settlement outcome")
        changed = self.db.execute(
            """UPDATE usage_reservations SET status='committed',outcome=?,settled_at=?
               WHERE id=? AND status IN ('reserved','started')""",
            (outcome, _iso(), reservation_id),
        )
        return changed == 1

    def release(self, reservation_id: str) -> bool:
        """Release only a reservation whose job is known not to have started."""
        changed = self.db.execute(
            """UPDATE usage_reservations SET status='released',released_at=?
               WHERE id=? AND status='reserved'""",
            (_iso(), reservation_id),
        )
        return changed == 1

    def usage_snapshot(self, tenant_id: str, entitlement: Entitlement) -> dict[str, Any]:
        period = entitlement.period_key()
        rows = self.db.query_all(
            """SELECT status,COUNT(*) AS total FROM usage_reservations
               WHERE tenant_id=? AND period=? GROUP BY status""",
            (tenant_id, period),
        )
        counts = {str(row["status"]): int(row["total"]) for row in rows}
        storage = self.db.query_one(
            "SELECT COALESCE(SUM(size_bytes),0) AS total FROM artifacts WHERE tenant_id=?",
            (tenant_id,),
        )
        return {
            "period": period,
            "plan_id": entitlement.plan_id,
            "limits": entitlement.limits,
            "executions_used": counts.get("committed", 0),
            "executions_in_flight": counts.get("reserved", 0) + counts.get("started", 0),
            "executions_reserved": counts.get("reserved", 0),
            "executions_started": counts.get("started", 0),
            "executions_released": counts.get("released", 0),
            "storage_bytes_used": int(storage["total"]) if storage else 0,
            "period_end": datetime.fromtimestamp(entitlement.period_end, tz=timezone.utc).isoformat(),
            "credits": None,
            "credits_authority": "platform",
        }

    # -- jobs -----------------------------------------------------------
    def get_job(self, tenant_id: str, job_id: str) -> dict[str, Any] | None:
        row = self.db.query_one(
            f"SELECT {_JOB_COLUMNS} FROM jobs WHERE tenant_id=? AND id=?",
            (tenant_id, job_id),
        )
        return _job(row) if row else None

    def list_jobs(self, tenant_id: str, *, user_id: str | None = None,
                  limit: int = 50, offset: int = 0,
                  status: str | None = None) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        clauses = ["tenant_id=?"]
        params: list[Any] = [tenant_id]
        if user_id and user_id != "*":
            clauses.append("user_id=?")
            params.append(user_id)
        if status:
            clauses.append("status=?")
            params.append(status)
        params.extend([limit, offset])
        rows = self.db.query_all(
            f"SELECT {_JOB_COLUMNS} FROM jobs WHERE {' AND '.join(clauses)} "
            "ORDER BY created_at DESC LIMIT ? OFFSET ?",
            tuple(params),
        )
        return [_job(row) for row in rows]

    def job_events(self, tenant_id: str, job_id: str) -> list[dict[str, Any]]:
        rows = self.db.query_all(
            """SELECT event_type,payload_json,created_at FROM job_events
               WHERE tenant_id=? AND job_id=? ORDER BY created_at LIMIT 500""",
            (tenant_id, job_id),
        )
        return [
            {"event_type": row["event_type"],
             "payload": _loads(row["payload_json"], {}),
             "created_at": row["created_at"]}
            for row in rows
        ]

    def request_cancel(self, tenant_id: str, user_id: str, job_id: str) -> dict[str, Any]:
        with self.db.transaction(immediate=True) as tx:
            row = tx.query_one(
                f"SELECT {_JOB_COLUMNS} FROM jobs WHERE tenant_id=? AND id=?",
                (tenant_id, job_id),
            )
            if row is None:
                raise StoreError("job-not-found", status=404)
            job = _job(row)
            if user_id != "*" and job["user_id"] != user_id:
                raise StoreError("job-not-found", status=404)
            if job["status"] not in {"pending_approval", "queued", "running"}:
                raise StoreError("job-not-cancellable", status=409)
            if job["status"] in {"pending_approval", "queued"}:
                tx.execute(
                    "UPDATE jobs SET status='cancelled',cancel_requested=1,finished_at=? WHERE id=? AND status=?",
                    (_iso(), job_id, job["status"]),
                )
                tx.execute(
                    "UPDATE usage_reservations SET status='released',released_at=? WHERE job_id=? AND status='reserved'",
                    (_iso(), job_id),
                )
                if job.get("approval_id"):
                    tx.execute(
                        "UPDATE approvals SET status='expired',decided_at=?,reason=? WHERE id=? AND status='pending'",
                        (_iso(), "job-cancelled", job["approval_id"]),
                    )
                self._event(tx, tenant_id, job_id, "job.cancelled", {"phase": job["status"]})
            else:
                tx.execute("UPDATE jobs SET cancel_requested=1 WHERE id=?", (job_id,))
                self._event(tx, tenant_id, job_id, "job.cancel_requested", {})
            updated = tx.query_one(f"SELECT {_JOB_COLUMNS} FROM jobs WHERE id=?", (job_id,))
            return _job(updated)

    # -- worker queue ---------------------------------------------------
    def claim_job(self, worker_id: str, *, lease_seconds: int) -> dict[str, Any] | None:
        now = _now()
        lease = now + timedelta(seconds=lease_seconds)
        with self.db.transaction(immediate=True) as tx:
            self._recover_expired(tx, now)
            if self.db.dialect == "sqlite":
                row = tx.query_one(
                    "SELECT id FROM jobs WHERE status='queued' ORDER BY queued_at,id LIMIT 1"
                )
                if row is None:
                    return None
                changed = tx.execute(
                    """UPDATE jobs SET status='running',worker_id=?,started_at=?,lease_expires_at=?,
                       attempts=attempts+1 WHERE id=? AND status='queued'""",
                    (worker_id, _iso(now), _iso(lease), row["id"]),
                )
                job_id = str(row["id"]) if changed == 1 else None
            else:
                row = tx.query_one(
                    """UPDATE jobs SET status='running',worker_id=?,started_at=?,lease_expires_at=?,
                       attempts=attempts+1
                       WHERE id=(SELECT id FROM jobs WHERE status='queued'
                                 ORDER BY queued_at,id FOR UPDATE SKIP LOCKED LIMIT 1)
                       RETURNING id""",
                    (worker_id, _iso(now), _iso(lease)),
                )
                job_id = str(row["id"]) if row else None
            if job_id is None:
                return None
            job = tx.query_one(f"SELECT {_JOB_COLUMNS} FROM jobs WHERE id=?", (job_id,))
            tx.execute(
                "UPDATE usage_reservations SET status='started',started_at=? WHERE job_id=? AND status='reserved'",
                (_iso(now), job_id),
            )
            self._event(tx, str(job["tenant_id"]), job_id, "job.started", {"worker_id": worker_id})
            return _job(job)

    def heartbeat(self, worker_id: str, job_id: str, *, lease_seconds: int) -> bool:
        changed = self.db.execute(
            """UPDATE jobs SET lease_expires_at=? WHERE id=? AND worker_id=? AND status='running'""",
            (_iso(_now() + timedelta(seconds=lease_seconds)), job_id, worker_id),
        )
        return changed == 1

    def job_cancel_requested(self, job_id: str) -> bool:
        row = self.db.query_one("SELECT cancel_requested FROM jobs WHERE id=?", (job_id,))
        return bool(row and row["cancel_requested"])

    def finish_job(self, *, worker_id: str, job_id: str, status: str,
                   error_code: str | None = None, error_detail: str | None = None,
                   result_artifact_id: str | None = None,
                   settle_outcome: str | None = None) -> bool:
        """Finish a claimed job and settle its reservation in one transaction.

        The update only matches the current worker and a ``running`` job, so a
        stale worker cannot overwrite a recovered job. Settlement uses the same
        transition guard as :meth:`settle`, which makes double settlement
        impossible even if the worker retries.
        """
        if status not in {"succeeded", "failed", "cancelled"}:
            raise ValueError("invalid terminal job status")
        if settle_outcome is not None and settle_outcome not in {"completed", "failed", "canceled"}:
            raise ValueError("invalid settlement outcome")
        with self.db.transaction(immediate=True) as tx:
            changed = tx.execute(
                """UPDATE jobs SET status=?,error_code=?,error_detail=?,result_artifact_id=?,
                   finished_at=?,lease_expires_at=NULL
                   WHERE id=? AND worker_id=? AND status='running'""",
                (status, error_code, (error_detail or "")[:1000] or None,
                 result_artifact_id, _iso(), job_id, worker_id),
            )
            if changed != 1:
                return False
            row = tx.query_one("SELECT tenant_id FROM jobs WHERE id=?", (job_id,))
            if not row:
                return False
            if settle_outcome is not None:
                tx.execute(
                    """UPDATE usage_reservations SET status='committed',outcome=?,settled_at=?
                       WHERE job_id=? AND status IN ('reserved','started')""",
                    (settle_outcome, _iso(), job_id),
                )
            self._event(tx, str(row["tenant_id"]), job_id, f"job.{status}", {
                "error_code": error_code,
            })
            return True

    def _recover_expired(self, tx: Any, now: datetime) -> None:
        expired = tx.query_all(
            """SELECT id,tenant_id,worker_id FROM jobs
               WHERE status='running' AND lease_expires_at IS NOT NULL AND lease_expires_at < ?""",
            (_iso(now),),
        )
        for row in expired:
            job_id = str(row["id"])
            tx.execute(
                "UPDATE jobs SET status='failed',error_code='worker-lease-expired',finished_at=? WHERE id=?",
                (_iso(now), job_id),
            )
            tx.execute(
                """UPDATE usage_reservations SET status='committed',outcome='failed',settled_at=?
                   WHERE job_id=? AND status IN ('reserved','started')""",
                (_iso(now), job_id),
            )
            self._event(tx, str(row["tenant_id"]), job_id, "job.failed", {
                "error_code": "worker-lease-expired", "previous_worker": row["worker_id"],
            })

    # -- approvals ------------------------------------------------------
    def list_approvals(self, tenant_id: str, *, status: str | None = None,
                       limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        clauses = ["tenant_id=?"]
        params: list[Any] = [tenant_id]
        if status:
            clauses.append("status=?")
            params.append(status)
        params.extend([max(1, min(int(limit), 200)), max(0, int(offset))])
        rows = self.db.query_all(
            f"""SELECT id,user_id,job_id,action,resource,risk_level,status,requested_at,
                       expires_at,decided_at,decided_by,reason
                FROM approvals WHERE {' AND '.join(clauses)}
                ORDER BY requested_at DESC LIMIT ? OFFSET ?""",
            tuple(params),
        )
        return [dict(row) for row in rows]

    def get_approval(self, tenant_id: str, approval_id: str) -> dict[str, Any] | None:
        row = self.db.query_one(
            "SELECT * FROM approvals WHERE tenant_id=? AND id=?", (tenant_id, approval_id)
        )
        return dict(row) if row else None

    def decide_approval(self, *, tenant_id: str, approver_id: str, approval_id: str,
                        approved: bool, reason: str) -> dict[str, Any]:
        if not isinstance(reason, str) or not 3 <= len(reason.strip()) <= 500:
            raise StoreError("approval-reason-required", status=400)
        with self.db.transaction(immediate=True) as tx:
            row = tx.query_one(
                "SELECT * FROM approvals WHERE tenant_id=? AND id=?", (tenant_id, approval_id)
            )
            if row is None:
                raise StoreError("approval-not-found", status=404)
            if row["status"] != "pending":
                raise StoreError("approval-already-decided", status=409)
            if row["user_id"] == approver_id:
                raise StoreError("self-approval-forbidden", status=403)
            if str(row["expires_at"]) < _iso():
                tx.execute(
                    "UPDATE approvals SET status='expired',decided_at=?,reason=? WHERE id=?",
                    (_iso(), "approval-expired", approval_id),
                )
                tx.execute(
                    "UPDATE jobs SET status='cancelled',finished_at=?,error_code='approval-expired' WHERE id=?",
                    (_iso(), row["job_id"]),
                )
                tx.execute(
                    "UPDATE usage_reservations SET status='released',released_at=? WHERE job_id=? AND status='reserved'",
                    (_iso(), row["job_id"]),
                )
                raise StoreError("approval-expired", status=409)
            status = "consumed" if approved else "rejected"
            tx.execute(
                "UPDATE approvals SET status=?,decided_at=?,decided_by=?,reason=? WHERE id=? AND status='pending'",
                (status, _iso(), approver_id, reason.strip(), approval_id),
            )
            if approved:
                tx.execute(
                    "UPDATE jobs SET status='queued',queued_at=? WHERE id=? AND status='pending_approval'",
                    (_iso(), row["job_id"]),
                )
                self._event(tx, tenant_id, str(row["job_id"]), "job.queued", {"approval_id": approval_id})
            else:
                tx.execute(
                    "UPDATE jobs SET status='cancelled',finished_at=?,error_code='approval-rejected' WHERE id=?",
                    (_iso(), row["job_id"]),
                )
                tx.execute(
                    "UPDATE usage_reservations SET status='released',released_at=? WHERE job_id=? AND status='reserved'",
                    (_iso(), row["job_id"]),
                )
                self._event(tx, tenant_id, str(row["job_id"]), "job.cancelled", {"reason": "approval-rejected"})
            updated = tx.query_one("SELECT * FROM approvals WHERE id=?", (approval_id,))
            return dict(updated)

    # -- artifacts ------------------------------------------------------
    def register_artifact(self, *, tenant_id: str, job_id: str | None, kind: str,
                          storage_key: str, filename: str, size_bytes: int,
                          sha256: str, media_type: str) -> str:
        artifact_id = str(uuid4())
        self.db.execute(
            """INSERT INTO artifacts(id,tenant_id,job_id,kind,storage_key,filename,size_bytes,
               sha256,media_type,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (artifact_id, tenant_id, job_id, kind, storage_key, filename,
             size_bytes, sha256, media_type, _iso()),
        )
        return artifact_id

    def get_artifact(self, tenant_id: str, artifact_id: str) -> dict[str, Any] | None:
        row = self.db.query_one(
            "SELECT * FROM artifacts WHERE tenant_id=? AND id=?", (tenant_id, artifact_id)
        )
        return dict(row) if row else None

    def list_artifacts(self, tenant_id: str, *, job_id: str | None = None,
                       limit: int = 50) -> list[dict[str, Any]]:
        if job_id:
            rows = self.db.query_all(
                """SELECT id,job_id,kind,filename,size_bytes,sha256,media_type,created_at
                   FROM artifacts WHERE tenant_id=? AND job_id=? ORDER BY created_at DESC LIMIT ?""",
                (tenant_id, job_id, max(1, min(int(limit), 200))),
            )
        else:
            rows = self.db.query_all(
                """SELECT id,job_id,kind,filename,size_bytes,sha256,media_type,created_at
                   FROM artifacts WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?""",
                (tenant_id, max(1, min(int(limit), 200))),
            )
        return [dict(row) for row in rows]

    def storage_used(self, tenant_id: str) -> int:
        row = self.db.query_one(
            "SELECT COALESCE(SUM(size_bytes),0) AS total FROM artifacts WHERE tenant_id=?",
            (tenant_id,),
        )
        return int(row["total"]) if row else 0

    # -- helpers --------------------------------------------------------
    @staticmethod
    def _event(tx: Any, tenant_id: str, job_id: str, event_type: str,
               payload: dict[str, Any]) -> None:
        tx.execute(
            """INSERT INTO job_events(id,tenant_id,job_id,event_type,payload_json,created_at)
               VALUES(?,?,?,?,?,?)""",
            (str(uuid4()), tenant_id, job_id, event_type, _json(payload), _iso()),
        )
