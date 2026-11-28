"""Signed offline licensing primitives for Axyron-Core."""

from core.licensing.lease import (
    LicenseLeaseError,
    VerifiedLicenseLease,
    verify_signed_lease,
)
from core.licensing.state import LocalLicenseState, LocalLicenseStateStore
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
