"""Task-bound, principal-scoped evidence records with explicit trust labels."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from hashlib import sha256
import json
from threading import RLock
from typing import Protocol
from uuid import uuid4

MAX_EVIDENCE_BYTES = 1024 * 1024
MAX_EVIDENCE_LIST_ITEMS = 50


class EvidenceClassification(StrEnum):
    UNCLASSIFIED = "unclassified"
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


@dataclass(frozen=True, slots=True)
class EvidenceRecord:
    evidence_id: str
    task_id: str
    principal_id: str
    kind: str
    content: bytes
    digest: str
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    source_label_unverified: str = "unspecified"
    classification: EvidenceClassification = EvidenceClassification.UNCLASSIFIED
    media_type: str = "application/octet-stream"
    origin_verified: bool = False

    def canonical_digest(self) -> str:
        """Bind bytes and provenance claims to the task/principal envelope.

        The source label is deliberately a claim, not an authenticated identity.
        """
        envelope = {
            "schema": "axyron.evidence.v1",
            "evidence_id": self.evidence_id,
            "task_id": self.task_id,
            "principal_id": self.principal_id,
            "kind": self.kind,
            "content_sha256": sha256(self.content).hexdigest(),
            "content_bytes": len(self.content),
            "created_at": self.created_at.astimezone(timezone.utc).isoformat(),
            "source_label_unverified": self.source_label_unverified,
            "classification": self.classification.value,
            "media_type": self.media_type,
            "origin_verified": False,
        }
        encoded = json.dumps(envelope, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False, allow_nan=False).encode("utf-8")
        return sha256(b"axyron-evidence-envelope-v1\\0" + encoded).hexdigest()


class EvidenceStore(Protocol):
    def append(self, task_id: str, principal_id: str, kind: str, content: bytes,
               *, source_label: str = "unspecified",
               classification: EvidenceClassification = EvidenceClassification.UNCLASSIFIED,
               media_type: str = "application/octet-stream",
               evidence_id: str | None = None) -> EvidenceRecord: ...
    def get(self, evidence_id: str, task_id: str, *, principal_id: str) -> EvidenceRecord | None: ...
    def list_for_task(self, task_id: str, *, principal_id: str,
                      limit: int = MAX_EVIDENCE_LIST_ITEMS + 1, offset: int = 0, kind_prefix: str | None = None) -> tuple[EvidenceRecord, ...]: ...


class InMemoryEvidenceStore:
    """Process-local evidence staging; not durable storage or source authentication."""
    def __init__(self) -> None:
        self._records: list[EvidenceRecord] = []
        self._lock = RLock()

    def append(self, task_id: str, principal_id: str, kind: str, content: bytes,
               *, source_label: str = "unspecified",
               classification: EvidenceClassification = EvidenceClassification.UNCLASSIFIED,
               media_type: str = "application/octet-stream",
               evidence_id: str | None = None) -> EvidenceRecord:
        for name, value in (("task_id", task_id), ("principal_id", principal_id),
                            ("kind", kind), ("source_label", source_label),
                            ("media_type", media_type)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(content, bytes):
            raise TypeError("evidence content must be bytes")
        if len(content) > MAX_EVIDENCE_BYTES:
            raise ValueError("evidence content exceeds 1 MiB")
        if not isinstance(classification, EvidenceClassification):
            raise TypeError("classification must be an EvidenceClassification")
        if evidence_id is None:
            evidence_id = str(uuid4())
        if not isinstance(evidence_id, str) or not evidence_id.strip():
            raise ValueError("evidence_id must be a non-empty string when supplied")
        record = EvidenceRecord(
            evidence_id=evidence_id, task_id=task_id, principal_id=principal_id,
            kind=kind, content=content, digest="", created_at=datetime.now(timezone.utc),
            source_label_unverified=source_label, classification=classification,
            media_type=media_type, origin_verified=False,
        )
        stored = EvidenceRecord(
            evidence_id=record.evidence_id, task_id=record.task_id,
            principal_id=record.principal_id, kind=record.kind,
            content=record.content, digest=record.canonical_digest(),
            created_at=record.created_at,
            source_label_unverified=record.source_label_unverified,
            classification=record.classification, media_type=record.media_type,
            origin_verified=False,
        )
        with self._lock:
            for existing in self._records:
                if existing.evidence_id == stored.evidence_id:
                    if (
                        existing.task_id != stored.task_id
                        or existing.principal_id != stored.principal_id
                        or existing.kind != stored.kind
                        or existing.content != stored.content
                        or existing.source_label_unverified != stored.source_label_unverified
                        or existing.classification != stored.classification
                        or existing.media_type != stored.media_type
                    ):
                        raise ValueError(
                            "evidence_id already exists with different immutable content"
                        )
                    return existing
            self._records.append(stored)
        return stored

    def get(self, evidence_id: str, task_id: str, *, principal_id: str) -> EvidenceRecord | None:
        for name, value in (("evidence_id", evidence_id), ("task_id", task_id),
                            ("principal_id", principal_id)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        with self._lock:
            return next((x for x in self._records
                         if x.evidence_id == evidence_id and x.task_id == task_id
                         and x.principal_id == principal_id), None)

    def list_for_task(self, task_id: str, *, principal_id: str,
                      limit: int = MAX_EVIDENCE_LIST_ITEMS + 1,
                      offset: int = 0,
                      kind_prefix: str | None = None) -> tuple[EvidenceRecord, ...]:
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValueError("task_id must be a non-empty string")
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise ValueError("principal_id must be a non-empty string")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset <= 10000000:
            raise ValueError("offset must be between 0 and 10000000")
        if kind_prefix is not None and (not isinstance(kind_prefix, str) or not kind_prefix):
            raise ValueError("kind_prefix must be a non-empty string")
        with self._lock:
            matches = (x for x in self._records
                       if x.task_id == task_id and x.principal_id == principal_id
                       and (kind_prefix is None or x.kind.startswith(kind_prefix)))
            page = []
            for index, item in enumerate(matches):
                if index < offset:
                    continue
                if len(page) >= limit:
                    break
                page.append(item)
            return tuple(page)

    def verify(self) -> bool:
        with self._lock:
            return all(x.origin_verified is False and
                       x.digest == x.canonical_digest() for x in self._records)
