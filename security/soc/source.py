"""Durable SOC alert-source contracts and replay-safe monitoring primitives.

External connectors implement the source protocol and hand bounded alert
envelopes to the monitor. Cursor advancement happens only after successful
SOC ingestion; a crash before cursor persistence therefore causes replay,
which is safe because SOC triage has persistent fingerprint deduplication.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Protocol

from .triage import IngestionSummary, SOCTriageEngine


@dataclass(frozen=True, slots=True)
class SOCSourceAlert:
    source_id: str
    event_id: str
    cursor: str
    finding: Mapping[str, Any]

    def __post_init__(self) -> None:
        for name, value, limit in (
            ("source_id", self.source_id, 128),
            ("event_id", self.event_id, 256),
            ("cursor", self.cursor, 512),
        ):
            if not isinstance(value, str) or not value.strip() or len(value) > limit:
                raise ValueError(f"{name} must be a non-empty bounded string")
        if not isinstance(self.finding, Mapping):
            raise TypeError("finding must be an object")


@dataclass(frozen=True, slots=True)
class SOCSourceBatch:
    source_id: str
    next_cursor: str
    alerts: tuple[SOCSourceAlert, ...]
    fetched_at: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.source_id, str) or not self.source_id.strip():
            raise ValueError("source_id must be non-empty")
        if not isinstance(self.next_cursor, str) or not self.next_cursor.strip() or len(self.next_cursor) > 512:
            raise ValueError("next_cursor must be a bounded non-empty string")
        if not self.alerts:
            raise ValueError("source batch must contain at least one alert")
        if self.fetched_at.tzinfo is None:
            raise ValueError("fetched_at must be timezone-aware")
        if any(alert.source_id != self.source_id for alert in self.alerts):
            raise ValueError("all alerts must belong to the batch source")
        if len({alert.event_id for alert in self.alerts}) != len(self.alerts):
            raise ValueError("source event IDs must be unique within a batch")


class SOCAlertSource(Protocol):
    source_id: str

    def poll(self, *, cursor: str | None, limit: int) -> SOCSourceBatch:
        """Return a bounded batch and the cursor to persist after ingestion."""


@dataclass(frozen=True, slots=True)
class SOCMonitorResult:
    source_id: str
    previous_cursor: str | None
    committed_cursor: str
    alerts_seen: int
    alerts_ingested: int
    duplicate_findings: int
    ingestion: IngestionSummary


class SOCSourceMonitor:
    """Poll one source and advance its durable cursor after ingestion succeeds."""

    def __init__(self, *, store, triage: SOCTriageEngine) -> None:
        from .cases import SQLiteSOCCaseStore

        if not isinstance(store, SQLiteSOCCaseStore):
            raise TypeError("store must be a SQLiteSOCCaseStore")
        if not isinstance(triage, SOCTriageEngine):
            raise TypeError("triage must be a SOCTriageEngine")
        if triage._store is not store:
            raise ValueError("triage must use the supplied store")
        self._store = store
        self._triage = triage

    def poll_once(
        self,
        *,
        source: SOCAlertSource,
        task_id: str,
        principal_id: str,
        agent_id: str,
        limit: int = 100,
    ) -> SOCMonitorResult:
        source_id = getattr(source, "source_id", None)
        if not isinstance(source_id, str) or not source_id.strip():
            raise TypeError("source must expose a non-empty source_id")
        if not hasattr(source, "poll") or not callable(source.poll):
            raise TypeError("source must implement poll")
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")

        previous = self._store.get_source_cursor(
            principal_id=principal_id, source_id=source_id
        )
        batch = source.poll(cursor=previous, limit=limit)
        if not isinstance(batch, SOCSourceBatch):
            raise TypeError("source.poll must return SOCSourceBatch")
        if batch.source_id != source_id:
            raise ValueError("source identity does not match source batch")
        if len(batch.alerts) > limit:
            raise ValueError("source returned more alerts than requested")
        if not batch.alerts:
            raise ValueError("empty source batches are not valid monitor cycles")

        findings = tuple(alert.finding for alert in batch.alerts)
        summary = self._triage.ingest(
            task_id=task_id, principal_id=principal_id, agent_id=agent_id,
            output={"findings": findings},
        )
        self._store.save_source_cursor(
            principal_id=principal_id,
            source_id=batch.source_id,
            cursor=batch.next_cursor,
        )
        return SOCMonitorResult(
            source_id=batch.source_id,
            previous_cursor=previous,
            committed_cursor=batch.next_cursor,
            alerts_seen=len(batch.alerts),
            alerts_ingested=summary.findings_created,
            duplicate_findings=summary.duplicates_suppressed,
            ingestion=summary,
        )


def utc_now() -> datetime:
    return datetime.now(timezone.utc)
