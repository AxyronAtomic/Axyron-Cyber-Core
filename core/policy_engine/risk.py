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
        if any(x in action_l for x in ("delete", "disable", "execute", "isolate", "contain")):
            reasons.append("state-changing-security-action")
        if any(x in resource_l for x in ("production", "credential", "secret", "identity", "firewall")):
            reasons.append("sensitive-resource")
        if "delete" in action_l or "credential" in resource_l or "secret" in resource_l:
            level = RiskLevel.CRITICAL
        elif reasons:
            level = RiskLevel.HIGH
        else:
            level = RiskLevel.LOW
        return RiskAssessment(level, tuple(reasons), level in (RiskLevel.HIGH, RiskLevel.CRITICAL))
