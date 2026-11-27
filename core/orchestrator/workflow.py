"""Plan->validate->execute->observe->revise workflow baseline."""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class WorkflowPhase(str, Enum):
    PLAN = "plan"
    VALIDATE = "validate"
    EXECUTE = "execute"
    OBSERVE = "observe"
    REVISE = "revise"
    COMPLETE = "complete"
    FAILED = "failed"


@dataclass
class WorkflowStep:
    phase: WorkflowPhase
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class WorkflowState:
    task_id: str
    phase: WorkflowPhase = WorkflowPhase.PLAN
    steps: list[WorkflowStep] = field(default_factory=list)
    confidence: float = 0.0
    uncertainty: str = ""

    def advance(self, phase: WorkflowPhase, detail: str, evidence: dict[str, Any] | None = None) -> None:
        self.steps.append(WorkflowStep(self.phase, detail, evidence or {}))
        self.phase = phase

    def fail(self, detail: str, evidence: dict[str, Any] | None = None) -> None:
        self.advance(WorkflowPhase.FAILED, detail, evidence)
