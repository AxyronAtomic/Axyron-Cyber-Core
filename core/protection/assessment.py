"""Read-only ARPS assessment adapter for Integrity Guardian and LicenseGuard.

This component classifies existing evidence only. It never changes the ARPS
state, blocks a service, deletes files, or performs recovery.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.integrity.guardian import IntegrityGuardian, read_trusted_public_key
from core.protection.state_machine import ARPSClassification


@dataclass(frozen=True, slots=True)
class ARPSAssessment:
    classification: ARPSClassification
    reason_code: str
    integrity_findings: tuple[str, ...] = ()
    license_status: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.classification, ARPSClassification):
            raise TypeError("classification must be ARPSClassification")
        if not isinstance(self.reason_code, str) or not self.reason_code.strip():
            raise ValueError("reason_code is required")
        if not isinstance(self.integrity_findings, tuple) or any(
            not isinstance(item, str) or not item for item in self.integrity_findings
        ):
            raise TypeError("integrity_findings must be a tuple of non-empty strings")
        if self.license_status is not None and not isinstance(self.license_status, str):
            raise TypeError("license_status must be a string or None")


class ARPSAssessor:
    """Classify trusted integrity evidence first, then the signed local lease.

    Integrity is checked before license status so a confirmed signed-file
    mismatch cannot be hidden by a simultaneous license/network problem.
    Trust-anchor/manifest errors, operational findings and all license failures
    remain review states; none of them authorize cleanup.
    """

    _CONFIRMED_FINDINGS = frozenset({"HASH_MISMATCH", "CRITICAL_FILE_MISSING"})

    def __init__(
        self,
        *,
        manifest_path: str | Path | None = None,
        installation_root: str | Path | None = None,
        integrity_public_key_path: str | Path | None = None,
        integrity_guard: Any | None = None,
        license_guard: Any | None = None,
    ) -> None:
        paths = (manifest_path, installation_root, integrity_public_key_path)
        if integrity_guard is None:
            supplied = [value is not None for value in paths]
            if any(supplied) and not all(supplied):
                raise ValueError("all integrity paths must be supplied together")
            if all(supplied):
                for name, value in zip(
                    ("manifest_path", "installation_root", "integrity_public_key_path"), paths,
                ):
                    if not isinstance(value, (str, Path)) or not str(value).strip():
                        raise ValueError(f"{name} must be a non-empty path")
        elif not callable(getattr(integrity_guard, "verify", None)):
            raise TypeError("integrity_guard must provide verify()")
        self._manifest_path = Path(manifest_path) if manifest_path is not None else None
        self._installation_root = Path(installation_root) if installation_root is not None else None
        self._integrity_public_key_path = Path(integrity_public_key_path) if integrity_public_key_path is not None else None
        self._integrity_guard = integrity_guard
        self._license_guard = license_guard

    def assess(self) -> ARPSAssessment:
        if self._integrity_guard is not None:
            try:
                report = self._integrity_guard.verify()
            except Exception:
                return ARPSAssessment(
                    ARPSClassification.OPERATIONAL_REVIEW,
                    "integrity_verification_error",
                )
        elif self._integrity_manifest_path is None:
            return ARPSAssessment(
                ARPSClassification.TRUST_REVIEW,
                "integrity_guard_unavailable",
            )
        else:
            try:
                public_key = read_trusted_public_key(self._integrity_public_key_path)
            except (OSError, ValueError, TypeError):
                return ARPSAssessment(
                    ARPSClassification.TRUST_REVIEW,
                    "integrity_trust_anchor_unavailable",
                )
            try:
                guardian = IntegrityGuardian(
                    manifest_path=self._manifest_path,
                    installation_root=self._installation_root,
                    trusted_public_key=public_key,
                )
                report = guardian.verify()
            except (OSError, ValueError, TypeError):
                return ARPSAssessment(
                    ARPSClassification.TRUST_REVIEW,
                    "integrity_manifest_unavailable_or_invalid",
                )
            except Exception:
                return ARPSAssessment(
                    ARPSClassification.OPERATIONAL_REVIEW,
                    "integrity_verification_error",
                )

        findings = tuple(finding.reason for finding in report.findings)
        if not report.verified:
            return ARPSAssessment(
                ARPSClassification.TRUST_REVIEW,
                "integrity_manifest_signature_invalid",
                findings,
            )
        if findings:
            if all(reason in self._CONFIRMED_FINDINGS for reason in findings):
                return ARPSAssessment(
                    ARPSClassification.TAMPER_CONFIRMED,
                    "signed_critical_component_mismatch",
                    findings,
                )
            return ARPSAssessment(
                ARPSClassification.OPERATIONAL_REVIEW,
                "integrity_findings_require_review",
                findings,
            )

        if self._license_guard is None or not callable(getattr(self._license_guard, "verify", None)):
            return ARPSAssessment(
                ARPSClassification.LICENSE_REVIEW,
                "license_guard_unavailable",
            )
        try:
            lease = self._license_guard.verify()
        except Exception:
            return ARPSAssessment(
                ARPSClassification.LICENSE_REVIEW,
                "license_lease_unverifiable",
            )

        status = getattr(lease, "status", None)
        if status == "active":
            return ARPSAssessment(
                ARPSClassification.CLEAN,
                "integrity_and_license_valid",
                license_status=status,
            )
        if status == "offline_grace":
            return ARPSAssessment(
                ARPSClassification.OFFLINE_ALLOWED,
                "integrity_valid_and_signed_offline_lease_valid",
                license_status=status,
            )
        return ARPSAssessment(
            ARPSClassification.LICENSE_REVIEW,
            "license_status_not_usable",
            license_status=status if isinstance(status, str) else None,
        )
