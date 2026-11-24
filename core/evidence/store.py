"""Append-only evidence with task/principal binding and content digests."""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
import json
from threading import RLock
from typing import Protocol
from uuid import uuid4

@dataclass(frozen=True, slots=True)
class EvidenceRecord:
    evidence_id: str
    task_id: str
    principal_id: str
    kind: str
    content: bytes
    digest: str
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    def canonical_digest(self) -> str:
        return sha256(self.content).hexdigest()

class EvidenceStore(Protocol):
    def append(self, task_id: str, principal_id: str, kind: str, content: bytes) -> EvidenceRecord: ...
    def list_for_task(self, task_id: str) -> tuple[EvidenceRecord, ...]: ...

class InMemoryEvidenceStore:
    def __init__(self) -> None:
        self._records: list[EvidenceRecord] = []
        self._lock = RLock()
    def append(self, task_id: str, principal_id: str, kind: str, content: bytes) -> EvidenceRecord:
        if not task_id.strip() or not principal_id.strip() or not kind.strip(): raise ValueError("task, principal and kind are required")
        if not isinstance(content, bytes): raise TypeError("evidence content must be bytes")
        digest=sha256(content).hexdigest()
        record=EvidenceRecord(str(uuid4()),task_id,principal_id,kind,content,digest)
        with self._lock: self._records.append(record)
        return record
    def list_for_task(self, task_id: str) -> tuple[EvidenceRecord, ...]:
        with self._lock: return tuple(x for x in self._records if x.task_id == task_id)
    def verify(self) -> bool:
        with self._lock: return all(x.digest == x.canonical_digest() for x in self._records)
