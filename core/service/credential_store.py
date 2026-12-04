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


class OSKeyringCredentialStore:
    """Persist credentials only in an OS-managed credential vault.

    Supported backends are macOS Keychain, Windows Credential Manager, and
    Linux Secret Service. Unknown, fail, chained, and file-backed keyring
    implementations are rejected rather than silently falling back to disk.
    """

    _SERVICE = "Axyron CORE"
    _ALLOWED_BACKEND_MODULES = {
        "keyring.backends.macOS",
        "keyring.backends.Windows",
        "keyring.backends.SecretService",
    }
    _MAX_REF_LENGTH = 256
    _MAX_VALUE_LENGTH = 65_536

    def __init__(self, *, backend=None) -> None:
        try:
            import keyring
        except ImportError as exc:
            raise RuntimeError(
                "OS credential storage requires the 'keyring' package"
            ) from exc

        try:
            selected = backend if backend is not None else keyring.get_keyring()
            module = type(selected).__module__
            priority = getattr(selected, "priority", 0)
        except Exception:
            raise RuntimeError("OS credential vault backend could not be initialized") from None
        if module not in self._ALLOWED_BACKEND_MODULES:
            raise RuntimeError(
                "no supported OS credential vault is available; refusing an unsafe keyring backend"
            )
        if isinstance(priority, bool) or not isinstance(priority, (int, float)) or priority <= 0:
            raise RuntimeError("OS credential vault backend is unavailable")
        for method in ("get_password", "set_password", "delete_password"):
            if not callable(getattr(selected, method, None)):
                raise RuntimeError("OS credential vault backend is incomplete")
        self._backend = selected

    @classmethod
    def _validate_ref(cls, ref: str) -> str:
        if (not isinstance(ref, str) or not ref.strip()
                or len(ref) > cls._MAX_REF_LENGTH
                or any(ord(ch) < 33 or ord(ch) > 126 for ch in ref)):
            raise ValueError("credential reference must be 1-256 printable ASCII characters")
        return ref.strip()

    @classmethod
    def _validate_value(cls, value: str) -> str:
        if (not isinstance(value, str) or not value
                or len(value) > cls._MAX_VALUE_LENGTH
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)):
            raise ValueError("credential value must be non-empty, bounded and contain no control characters")
        return value

    def get(self, ref: str) -> str | None:
        ref = self._validate_ref(ref)
        try:
            value = self._backend.get_password(self._SERVICE, ref)
        except Exception:
            raise RuntimeError("OS credential vault read failed") from None
        if value is not None and (
            not isinstance(value, str) or not value
            or len(value) > self._MAX_VALUE_LENGTH
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
        ):
            raise RuntimeError("OS credential vault returned an invalid credential")
        return value

    def put(self, ref: str, value: str) -> None:
        ref = self._validate_ref(ref)
        value = self._validate_value(value)
        try:
            self._backend.set_password(self._SERVICE, ref, value)
        except Exception:
            raise RuntimeError("OS credential vault write failed") from None

    def delete(self, ref: str) -> None:
        ref = self._validate_ref(ref)
        try:
            self._backend.delete_password(self._SERVICE, ref)
        except Exception as exc:
            # Deleting an absent credential is idempotent; other vault failures
            # must remain visible to the caller without leaking backend details.
            try:
                import keyring.errors
                if isinstance(exc, keyring.errors.PasswordDeleteError):
                    return
            except ImportError:
                pass
            raise RuntimeError("OS credential vault deletion failed") from None
