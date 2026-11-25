"""Typed, validated contracts shared by the local runtime."""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any
from uuid import uuid4

class TaskStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"

@dataclass(frozen=True, slots=True)
class TaskRequest:
    task_type: str
    target: str
    requested_by: str
    parameters: dict[str, Any] = field(default_factory=dict)
    task_id: str = field(default_factory=lambda: str(uuid4()))
    resume_from_task_id: str | None = None
    resume_checkpoint_id: str | None = None
    resume_approval_id: str | None = None
    resume_approver_id: str | None = None
    def __post_init__(self) -> None:
        for name in ("task_type", "target", "requested_by", "task_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.parameters, dict):
            raise TypeError("parameters must be a dictionary")
        resume_fields = (
            self.resume_from_task_id,
            self.resume_checkpoint_id,
            self.resume_approval_id,
            self.resume_approver_id,
        )
        if any(value is not None for value in resume_fields):
            if any(not isinstance(value, str) or not value.strip() for value in resume_fields):
                raise ValueError("checkpoint resume fields must be provided together as non-empty strings")

@dataclass(frozen=True, slots=True)
class TaskResult:
    task_id: str
    status: TaskStatus
    output: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    started_at: datetime | None = None
    finished_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

@dataclass(frozen=True, slots=True)
class AgentManifest:
    agent_id: str
    name: str
    supported_task_types: frozenset[str]
    version: str = "0.1.0"
    retry_safe: bool = False
    def __post_init__(self) -> None:
        if not self.agent_id.strip() or not self.name.strip():
            raise ValueError("agent_id and name are required")
        if not self.supported_task_types:
            raise ValueError("an agent must declare at least one task type")
        if not isinstance(self.retry_safe, bool):
            raise TypeError("retry_safe must be a boolean")


@dataclass(frozen=True, slots=True)
class CheckpointRecord:
    """Immutable, integrity-verifiable snapshot for a running task."""
    checkpoint_id: str
    task_id: str
    sequence: int
    payload: dict[str, Any]
    digest: str
    created_at: datetime
