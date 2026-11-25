"""Typed, principal-scoped GUI data adapters for local control surfaces."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol, Sequence

from core.evidence.sqlite_store import SQLiteEvidenceStore
from core.state.sqlite_store import SQLiteStateStore


@dataclass(frozen=True, slots=True)
class GuiTask:
    task_id: str
    task_type: str
    target: str
    status: str
    requested_by: str
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class GuiApproval:
    approval_id: str
    task_id: str
    action: str
    resource: str
    risk_level: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class GuiEvidence:
    evidence_id: str
    task_id: str
    kind: str
    classification: str
    digest: str
    created_at: datetime


@dataclass(frozen=True, slots=True)
class GuiSettings:
    service_host: str
    service_port: int
    request_timeout_seconds: float


class GuiDataProvider(Protocol):
    """Principal-scoped, read-only data source supplied by the trusted host."""

    def tasks(self) -> Sequence[GuiTask]:
        # The durable task table is not principal-scoped yet. Fail closed
        # rather than exposing another principal's task metadata.
        return ()

    def pending_approvals(self) -> Sequence[GuiApproval]: ...
    def evidence_for_task(self, task_id: str) -> Sequence[GuiEvidence]: ...
    def settings(self) -> GuiSettings: ...


class SQLiteGuiDataProvider:
    """Read-only adapter over durable local state and evidence stores."""

    def __init__(
        self,
        *,
        state_store: SQLiteStateStore,
        evidence_store: SQLiteEvidenceStore,
        principal_id: str,
        service_host: str = "127.0.0.1",
        service_port: int = 8765,
        request_timeout_seconds: float = 2.0,
    ) -> None:
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise ValueError("principal_id is required")
        if not isinstance(service_host, str) or not service_host.strip():
            raise ValueError("service_host is required")
        if isinstance(service_port, bool) or not isinstance(service_port, int) or not 1 <= service_port <= 65535:
            raise ValueError("service_port must be between 1 and 65535")
        if isinstance(request_timeout_seconds, bool) or not isinstance(request_timeout_seconds, (int, float)) or not 0.1 <= request_timeout_seconds <= 30:
            raise ValueError("request_timeout_seconds must be between 0.1 and 30 seconds")
        self._state = state_store
        self._evidence = evidence_store
        self._principal_id = principal_id
        self._settings = GuiSettings(
            service_host, service_port, float(request_timeout_seconds)
        )

    def tasks(self) -> Sequence[GuiTask]:
        list_views = getattr(self._state, "list_task_views", None)
        if not callable(list_views):
            return ()
        records = list_views(self._principal_id)
        return tuple(
            GuiTask(
                task_id=task_id,
                task_type=task_type,
                target=target,
                status=status,
                requested_by=requested_by,
                updated_at=updated_at,
            )
            for task_id, task_type, target, status, requested_by, updated_at in records
        )

    def pending_approvals(self) -> Sequence[GuiApproval]:
        requests = self._state.approval_store().recover()
        return tuple(
            GuiApproval(
                approval_id=request.approval_id,
                task_id=request.task_id,
                action=request.action,
                resource=request.resource,
                risk_level=request.risk_level,
                expires_at=request.expires_at,
            )
            for request in requests
            if request.principal_id == self._principal_id
        )

    def evidence_for_task(self, task_id: str) -> Sequence[GuiEvidence]:
        records = self._evidence.list_for_task(
            task_id, principal_id=self._principal_id
        )
        return tuple(
            GuiEvidence(
                evidence_id=record.evidence_id,
                task_id=record.task_id,
                kind=record.kind,
                classification=record.classification.value,
                digest=record.digest,
                created_at=record.created_at,
            )
            for record in records
        )

    def settings(self) -> GuiSettings:
        return self._settings


class EmptyGuiDataProvider:
    """Safe default used when optional local data stores are not composed."""

    def tasks(self) -> Sequence[GuiTask]:
        return ()

    def pending_approvals(self) -> Sequence[GuiApproval]:
        return ()

    def evidence_for_task(self, task_id: str) -> Sequence[GuiEvidence]:
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValueError("task_id is required")
        return ()

    def settings(self) -> GuiSettings:
        return GuiSettings("127.0.0.1", 8765, 2.0)
