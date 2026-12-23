"""Risk classification for security actions; high-risk actions require explicit approval."""
from __future__ import annotations
import re
from dataclasses import dataclass
from enum import StrEnum


def _has_token(text: str, candidates: tuple[str, ...]) -> bool:
    """Match whole action tokens, not substrings of identifiers like agent names.

    Agent identifiers such as ``agent.container_security_agent`` or
    ``agent.identity_security_agent`` must not be classified as the
    state-changing action ``contain`` or as a sensitive identity operation.
    """
    for candidate in candidates:
        pattern = rf"(?<![a-z0-9_]){re.escape(candidate)}(?![a-z0-9_])"
        if re.search(pattern, text):
            return True
    return False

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
        if _has_token(action_l, state_changing_actions) and action_l != "task.execute":
            reasons.append("state-changing-security-action")
        if action_l == "task.execute" and _has_token(task_type, state_changing_task_types):
            reasons.append("state-changing-security-action")
        identity_admin = task_type.startswith("identity.")
        if any(x in resource_l for x in ("production", "secret", "private_key", "firewall")):
            reasons.append("sensitive-resource")
        if ("credential" in resource_l and not identity_admin) or (_has_token(task_type, ("identity",)) and not identity_admin) or (resource_l.startswith("task:identity.") and not identity_admin):
            reasons.append("sensitive-resource")
        if _has_token(action_l, ("delete",)) or _has_token(task_type, ("delete",)) or "secret" in resource_l or "private_key" in resource_l:
            level = RiskLevel.CRITICAL
        elif reasons:
            level = RiskLevel.HIGH
        elif identity_admin:
            level = RiskLevel.MEDIUM
        else:
            level = RiskLevel.LOW
        return RiskAssessment(level, tuple(reasons), level in (RiskLevel.HIGH, RiskLevel.CRITICAL))
