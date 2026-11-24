"""Typed security principals and authenticated request context."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
class PrincipalType(StrEnum):
    LOCAL_USER = "local_user"
    LOCAL_SERVICE = "local_service"
    AGENT = "agent"
@dataclass(frozen=True, slots=True)
class SecurityPrincipal:
    principal_id: str
    principal_type: PrincipalType
    enabled: bool = True
    def __post_init__(self) -> None:
        if not self.principal_id.strip(): raise ValueError("principal_id is required")
@dataclass(frozen=True, slots=True)
class AuthContext:
    principal: SecurityPrincipal
    authenticated_at: datetime
    credential_id: str
    def __post_init__(self) -> None:
        if not self.credential_id.strip(): raise ValueError("credential_id is required")
        if self.authenticated_at.tzinfo is None: raise ValueError("authenticated_at must be timezone-aware")
    @classmethod
    def now(cls, principal: SecurityPrincipal, credential_id: str) -> "AuthContext":
        return cls(principal, datetime.now(timezone.utc), credential_id)
