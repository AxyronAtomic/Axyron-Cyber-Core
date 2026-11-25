"""Typed, read-only GUI data adapters for local control surfaces.

The GUI never owns privileged state. Providers are injected by the host and
must already enforce the caller's principal scope and Security Kernel policy.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol, Sequence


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
