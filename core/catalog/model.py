"""Validated contracts for catalog agents, skills and tools."""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any, Callable

def _nonempty(name: str, value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()

def _schema(name: str, value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise TypeError(f"{name} must be a dict schema")
    return value

@dataclass(frozen=True, slots=True)
class ToolSpec:
    tool_id: str
    name: str
    description: str
    args_schema: dict[str, Any]
    output_schema: dict[str, Any]
    required_permissions: tuple[str, ...]
    allowed_agents: tuple[str, ...] = ()
    timeout_seconds: float = 30.0
    audit_enabled: bool = True
    sandboxed: bool = False
    handler: Callable[..., Any] | None = None

    def __post_init__(self) -> None:
        _nonempty("tool_id", self.tool_id)
        _nonempty("name", self.name)
        _nonempty("description", self.description)
        _schema("args_schema", self.args_schema)
        _schema("output_schema", self.output_schema)
        if not isinstance(self.required_permissions, tuple):
            raise TypeError("required_permissions must be a tuple")
        if not isinstance(self.timeout_seconds, (int,float)) or isinstance(self.timeout_seconds,bool) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")

@dataclass(frozen=True, slots=True)
class SkillSpec:
    skill_id: str
    name: str
    description: str
    agent_id: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    required_permissions: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    timeout_seconds: float = 30.0
    handler: Callable[..., Any] | None = None

    def __post_init__(self) -> None:
        for f in ("skill_id","name","description","agent_id"):
            _nonempty(f, getattr(self,f))
        _schema("input_schema", self.input_schema)
        _schema("output_schema", self.output_schema)
        for f in ("required_permissions","allowed_tools"):
            if not isinstance(getattr(self,f), tuple):
                raise TypeError(f"{f} must be a tuple")

@dataclass(frozen=True, slots=True)
class AgentSpec:
    agent_id: str
    name: str
    domain: str
    description: str
    skills: tuple[str, ...]
    supported_tasks: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    permissions: tuple[str, ...]
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    memory_scopes: tuple[str, ...] = ("session","agent")
    timeout_seconds: float = 60.0
    retry_policy: dict[str, Any] = field(default_factory=lambda: {"max_attempts":1})
    trust_level: str = "standard"
    audit_enabled: bool = True

    def __post_init__(self) -> None:
        for f in ("agent_id","name","domain","description"):
            _nonempty(f, getattr(self,f))
        for f in ("skills","supported_tasks","allowed_tools","permissions","memory_scopes"):
            v = getattr(self,f)
            if not isinstance(v, tuple) or not v:
                raise ValueError(f"{f} must be a non-empty tuple")
        _schema("input_schema", self.input_schema)
        _schema("output_schema", self.output_schema)
        if self.trust_level not in {"standard","elevated","restricted"}:
            raise ValueError("invalid trust_level")
