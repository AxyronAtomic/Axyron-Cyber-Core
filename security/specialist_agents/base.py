from __future__ import annotations
from dataclasses import dataclass


@dataclass(frozen=True)
class AgentFinding:
    agent: str
    summary: str
    confidence: float
    evidence: tuple[str, ...] = ()
    uncertainty: str = ""


class SpecialistAgentBase:
    name = "base"
    def run(self, context: dict) -> AgentFinding:
        raise NotImplementedError
