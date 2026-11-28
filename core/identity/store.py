"""Fail-closed in-memory identity/credential registry for the local security kernel."""
from __future__ import annotations
from hashlib import sha256
from secrets import token_urlsafe
from typing import Protocol
from .models import AuthContext, SecurityPrincipal
class IdentityStore(Protocol):
    def authenticate(self, credential: str) -> AuthContext | None: ...
    def validate_context(self, context: AuthContext) -> bool: ...
    def get(self, principal_id: str) -> SecurityPrincipal | None: ...
class InMemoryIdentityStore:
    def __init__(self) -> None:
        self._principals: dict[str, SecurityPrincipal] = {}
        self._credentials: dict[str, str] = {}
    def register(self, principal: SecurityPrincipal) -> None:
        if principal.principal_id in self._principals: raise ValueError("principal already exists")
        self._principals[principal.principal_id] = principal
    def issue_credential(self, principal_id: str) -> str:
        principal = self._principals.get(principal_id)
        if principal is None or not principal.enabled: raise ValueError("principal is unknown or disabled")
        credential = token_urlsafe(32)
        self._credentials[sha256(credential.encode()).hexdigest()] = principal_id
        return credential
    def revoke_credential(self, credential: str) -> None:
        self._credentials.pop(sha256(credential.encode()).hexdigest(), None)
    def set_enabled(self, principal_id: str, enabled: bool) -> bool:
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise ValueError("principal_id is required")
        if not isinstance(enabled, bool):
            raise TypeError("enabled must be a boolean")
        principal = self._principals.get(principal_id)
        if principal is None:
            return False
        self._principals[principal_id] = SecurityPrincipal(
            principal.principal_id, principal.principal_type, enabled,
        )
        return True
    def authenticate(self, credential: str) -> AuthContext | None:
        if not isinstance(credential, str) or not credential: return None
        principal_id = self._credentials.get(sha256(credential.encode()).hexdigest())
        principal = self._principals.get(principal_id) if principal_id else None
        return AuthContext.now(principal, sha256(credential.encode()).hexdigest()) if principal and principal.enabled else None
    def validate_context(self, context: AuthContext) -> bool:
        if not isinstance(context, AuthContext) or not context.principal.enabled:
            return False
        principal_id = self._credentials.get(context.credential_id)
        if principal_id != context.principal.principal_id:
            return False
        current = self._principals.get(principal_id)
        return current is not None and current.enabled and current == context.principal

    def get(self, principal_id: str) -> SecurityPrincipal | None:
        principal = self._principals.get(principal_id)
        return principal if principal and principal.enabled else None
