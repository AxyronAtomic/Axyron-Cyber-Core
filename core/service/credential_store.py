"""Credential reference interface; no plaintext secret persistence in repo config."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


class CredentialStore(Protocol):
    def get(self, ref: str) -> str | None: ...
    def put(self, ref: str, value: str) -> None: ...
    def delete(self, ref: str) -> None: ...


@dataclass
class EnvCredentialStore:
    prefix: str = "AXYRON_SECRET_"

    def get(self, ref: str) -> str | None:
        import os
        key = self.prefix + "".join(c if c.isalnum() else "_" for c in ref).upper()
        v = os.environ.get(key)
        return v if v else None

    def put(self, ref: str, value: str) -> None:
        raise PermissionError("EnvCredentialStore is read-only; use OS keychain/secret manager")

    def delete(self, ref: str) -> None:
        raise PermissionError("EnvCredentialStore is read-only; use OS keychain/secret manager")
