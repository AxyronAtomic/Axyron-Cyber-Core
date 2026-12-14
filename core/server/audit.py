"""Persistent, tenant-scoped, append-only audit chain.

The chain detects accidental or unsophisticated tampering. It is not
externally anchored; production operators must ship audit digests to an
append-only external sink for stronger non-repudiation.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from core.server.db import Database
from core.server.security import redact_text

_ALLOWED_DECISIONS = {"allow", "deny", "record"}


class AuditService:
    def __init__(self, database: Database) -> None:
        self._db = database

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _hash(*, event_id: str, tenant_id: str, actor_user_id: str | None,
              actor_type: str, action: str, resource: str, decision: str,
              reason: str, job_id: str | None, correlation_id: str, ip: str | None,
              created_at: str, prev_hash: str) -> str:
        canonical = json.dumps({
            "id": event_id, "tenant_id": tenant_id, "actor_user_id": actor_user_id,
            "actor_type": actor_type, "action": action, "resource": resource,
            "decision": decision, "reason": reason, "job_id": job_id,
            "correlation_id": correlation_id, "ip": ip, "created_at": created_at,
            "prev_hash": prev_hash,
        }, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(canonical).hexdigest()

    def append(self, *, tenant_id: str, actor_user_id: str | None, actor_type: str,
               action: str, resource: str, decision: str, reason: str,
               job_id: str | None = None, correlation_id: str | None = None,
               ip: str | None = None) -> dict[str, Any]:
        if not isinstance(tenant_id, str) or not tenant_id:
            raise ValueError("tenant id is required")
        if decision not in _ALLOWED_DECISIONS:
            raise ValueError("invalid audit decision")
        if not isinstance(action, str) or not action:
            raise ValueError("audit action is required")
        event_id = str(uuid4())
        created_at = self._now()
        correlation = correlation_id or str(uuid4())
        safe = {
            "action": redact_text(action)[:200],
            "resource": redact_text(resource)[:512],
            "reason": redact_text(reason)[:512],
            "ip": (ip or "")[:200] or None,
        }
        with self._db.transaction(immediate=True) as tx:
            previous = tx.query_one(
                "SELECT hash FROM audit_events WHERE tenant_id=? ORDER BY sequence DESC LIMIT 1",
                (tenant_id,),
            )
            prev_hash = str(previous["hash"]) if previous else ""
            digest = self._hash(
                event_id=event_id, tenant_id=tenant_id, actor_user_id=actor_user_id,
                actor_type=actor_type, action=safe["action"], resource=safe["resource"],
                decision=decision, reason=safe["reason"], job_id=job_id,
                correlation_id=correlation, ip=safe["ip"], created_at=created_at,
                prev_hash=prev_hash,
            )
            tx.execute(
                """INSERT INTO audit_events(id,tenant_id,actor_user_id,actor_type,action,
                   resource,decision,reason,job_id,correlation_id,ip,created_at,prev_hash,hash)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (event_id, tenant_id, actor_user_id, actor_type, safe["action"],
                 safe["resource"], decision, safe["reason"], job_id, correlation,
                 safe["ip"], created_at, prev_hash, digest),
            )
        return {
            "id": event_id, "tenant_id": tenant_id, "actor_user_id": actor_user_id,
            "actor_type": actor_type, "action": safe["action"], "resource": safe["resource"],
            "decision": decision, "reason": safe["reason"], "job_id": job_id,
            "correlation_id": correlation, "created_at": created_at, "hash": digest,
        }

    def list(self, tenant_id: str, *, limit: int = 50, offset: int = 0,
             action: str | None = None, job_id: str | None = None) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        clauses = ["tenant_id=?"]
        params: list[Any] = [tenant_id]
        if action:
            clauses.append("action=?")
            params.append(action)
        if job_id:
            clauses.append("job_id=?")
            params.append(job_id)
        params.extend([limit, offset])
        rows = self._db.query_all(
            f"""SELECT id,actor_user_id,actor_type,action,resource,decision,reason,job_id,
                       correlation_id,created_at,hash
                FROM audit_events WHERE {' AND '.join(clauses)}
                ORDER BY sequence DESC LIMIT ? OFFSET ?""",
            tuple(params),
        )
        return [dict(row) for row in rows]

    def verify(self, tenant_id: str) -> bool:
        rows = self._db.query_all(
            """SELECT id,tenant_id,actor_user_id,actor_type,action,resource,decision,reason,
                      job_id,correlation_id,ip,created_at,prev_hash,hash
               FROM audit_events WHERE tenant_id=? ORDER BY sequence""",
            (tenant_id,),
        )
        previous = ""
        for row in rows:
            if row["prev_hash"] != previous:
                return False
            expected = self._hash(
                event_id=str(row["id"]), tenant_id=str(row["tenant_id"]),
                actor_user_id=row["actor_user_id"], actor_type=str(row["actor_type"]),
                action=str(row["action"]), resource=str(row["resource"]),
                decision=str(row["decision"]), reason=str(row["reason"]),
                job_id=row["job_id"], correlation_id=str(row["correlation_id"]),
                ip=row["ip"], created_at=str(row["created_at"]),
                prev_hash=str(row["prev_hash"]),
            )
            if expected != row["hash"]:
                return False
            previous = str(row["hash"])
        return True
