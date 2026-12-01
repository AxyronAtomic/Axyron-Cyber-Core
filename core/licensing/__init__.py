"""Signed offline licensing primitives for Axyron-Core.

Activation depends on the Platform client, and the Platform package re-exports
the licensing guard, so eager re-exports here create a circular import when
``core.licensing.activation`` is imported first. Re-exports are resolved
lazily; direct module imports remain the supported production path.
"""
from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING

from core.licensing.lease import (
    LicenseLeaseError,
    VerifiedLicenseLease,
    verify_signed_lease,
)
from core.licensing.state import LocalLicenseState, LocalLicenseStateStore

if TYPE_CHECKING:  # pragma: no cover - static only
    from core.licensing.activation import (
        CoreLicenseActivationClient,
        CoreLicenseActivationError,
        LicenseActivationResult,
    )
    from core.licensing.runtime_gate import LocalLicenseRuntimeGate

__all__ = [
    "LicenseLeaseError", "VerifiedLicenseLease", "verify_signed_lease",
    "LocalLicenseState", "LocalLicenseStateStore",
    "CoreLicenseActivationClient", "CoreLicenseActivationError",
    "LicenseActivationResult", "LocalLicenseRuntimeGate",
]

_LAZY = {
    "CoreLicenseActivationClient": ("core.licensing.activation", "CoreLicenseActivationClient"),
    "CoreLicenseActivationError": ("core.licensing.activation", "CoreLicenseActivationError"),
    "LicenseActivationResult": ("core.licensing.activation", "LicenseActivationResult"),
    "LocalLicenseRuntimeGate": ("core.licensing.runtime_gate", "LocalLicenseRuntimeGate"),
}


def __getattr__(name: str):
    target = _LAZY.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module = import_module(target[0])
    value = getattr(module, target[1])
    globals()[name] = value
    return value
