"""Append-only hash-chained audit trail for security decisions."""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
import json
from threading import RLock
from typing import Protocol
from uuid import uuid4
from core.secrets.store import SecretRedactor
@dataclass(frozen=True, slots=True)
class AuditEvent:
    event_id: str
    event_type: str
    principal_id: str | None
    action: str
    resource: str
    allowed: bool
    reason: str
    occurred_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    previous_digest: str = ""
    digest: str = ""
    @classmethod
    def create(cls, *, event_type: str, principal_id: str | None, action: str,
               resource: str, allowed: bool, reason: str,
               occurred_at: datetime | None = None) -> "AuditEvent":
        return cls(
            str(uuid4()), event_type, principal_id, action, resource,
            allowed, reason, occurred_at or datetime.now(timezone.utc),
        )
    def canonical(self) -> bytes:
        return json.dumps({"event_id":self.event_id,"event_type":self.event_type,"principal_id":self.principal_id,"action":self.action,"resource":self.resource,"allowed":self.allowed,"reason":self.reason,"occurred_at":self.occurred_at.isoformat(),"previous_digest":self.previous_digest},sort_keys=True,separators=(",",":")).encode()
def sanitize_audit_event(event: AuditEvent) -> AuditEvent:
    """Remove recognizable credentials before an event crosses the audit boundary."""
    if not isinstance(event, AuditEvent):
        raise TypeError("event must be an AuditEvent")
    redactor = SecretRedactor()
    def clean(value):
        return redactor.redact_text(value) if isinstance(value, str) else value
    return AuditEvent(
        event_id=event.event_id, event_type=clean(event.event_type),
        principal_id=clean(event.principal_id), action=clean(event.action),
        resource=clean(event.resource), allowed=event.allowed,
        reason=clean(event.reason), occurred_at=event.occurred_at,
        previous_digest=event.previous_digest, digest=event.digest,
    )

class AuditTrail(Protocol):
    def append(self, event: AuditEvent) -> AuditEvent: ...
class InMemoryAuditTrail:
    def __init__(self) -> None: self._events=[]; self._lock=RLock()
    def append(self, event: AuditEvent) -> AuditEvent:
        event = sanitize_audit_event(event)
        with self._lock:
            previous=self._events[-1].digest if self._events else ""
            candidate=AuditEvent(event.event_id or str(uuid4()),event.event_type,event.principal_id,event.action,event.resource,event.allowed,event.reason,event.occurred_at,previous,"")
            digest=sha256(candidate.canonical()).hexdigest()
            stored=AuditEvent(candidate.event_id,candidate.event_type,candidate.principal_id,candidate.action,candidate.resource,candidate.allowed,candidate.reason,candidate.occurred_at,candidate.previous_digest,digest)
            self._events.append(stored); return stored
    def events(self):
        with self._lock: return tuple(self._events)
    def verify(self) -> bool:
        previous=""
        with self._lock:
            for e in self._events:
                if e.previous_digest != previous: return False
                if sha256(AuditEvent(e.event_id,e.event_type,e.principal_id,e.action,e.resource,e.allowed,e.reason,e.occurred_at,e.previous_digest,"").canonical()).hexdigest()!=e.digest: return False
                previous=e.digest
        return True
