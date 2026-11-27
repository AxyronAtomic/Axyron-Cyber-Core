"""Risk classification for security actions; high-risk actions require explicit approval."""
from __future__ import annotations
from dataclasses import dataclass
from enum import StrEnum

class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

@dataclass(frozen=True, slots=True)
class RiskAssessment:
    level: RiskLevel
    reasons: tuple[str, ...] = ()
    approval_required: bool = False

class RiskClassifier:
    def classify(self, action: str, resource: str) -> RiskAssessment:
        action_l = action.lower()
        resource_l = resource.lower()
        reasons: list[str] = []
        task_type = ""
        if resource_l.startswith("task:"):
            parts = resource_l.split(":", 2)
            if len(parts) > 1:
                task_type = parts[1]
        state_changing_actions = ("delete", "disable", "isolate", "contain")
        state_changing_task_types = ("delete", "disable", "isolate", "contain", "remediate", "quarantine", "block")
        if any(x in action_l for x in state_changing_actions) and action_l != "task.execute":
            reasons.append("state-changing-security-action")
        if action_l == "task.execute" and any(x in task_type for x in state_changing_task_types):
            reasons.append("state-changing-security-action")
        identity_admin = task_type.startswith("identity.")
        if any(x in resource_l for x in ("production", "secret", "private_key", "firewall")):
            reasons.append("sensitive-resource")
        if ("credential" in resource_l and not identity_admin) or ("identity" in task_type and not identity_admin) or (resource_l.startswith("task:identity.") and not identity_admin):
            reasons.append("sensitive-resource")
        if "delete" in action_l or "delete" in task_type or "secret" in resource_l or "private_key" in resource_l:
            level = RiskLevel.CRITICAL
        elif reasons:
            level = RiskLevel.HIGH
        elif identity_admin:
            level = RiskLevel.MEDIUM
        else:
            level = RiskLevel.LOW
        return RiskAssessment(level, tuple(reasons), level in (RiskLevel.HIGH, RiskLevel.CRITICAL))
