"""Fail-closed secret storage with redaction-safe references."""
from __future__ import annotations
from hashlib import sha256
from secrets import token_urlsafe
from typing import Protocol

class SecretStore(Protocol):
    def put(self, owner: str, value: str) -> str: ...
    def get(self, owner: str, secret_id: str) -> str | None: ...
    def revoke(self, owner: str, secret_id: str) -> None: ...

class InMemorySecretStore:
    def __init__(self) -> None:
        self._values: dict[str, tuple[str, str]] = {}
        self._revoked: set[str] = set()
    def put(self, owner: str, value: str) -> str:
        if not isinstance(owner, str) or not owner.strip() or not isinstance(value, str) or not value:
            raise ValueError("owner and non-empty secret value are required")
        secret_id = token_urlsafe(24)
        self._values[secret_id] = (owner, value)
        return secret_id
    def get(self, owner: str, secret_id: str) -> str | None:
        record = self._values.get(secret_id)
        if record is None or secret_id in self._revoked or record[0] != owner:
            return None
        return record[1]
    def revoke(self, owner: str, secret_id: str) -> None:
        record = self._values.get(secret_id)
        if record is not None and record[0] == owner:
            self._revoked.add(secret_id)
    @staticmethod
    def reference(secret_id: str) -> str:
        return f"secret://{sha256(secret_id.encode()).hexdigest()[:16]}"
