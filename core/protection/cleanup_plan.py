"""Dry-run ARPS cleanup planning from an authenticated integrity manifest.

No method in this module mutates the installation. Execution requires a
separate, later-reviewed executor with its own journal and authorization gate.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path, PurePosixPath
from uuid import uuid4

from core.integrity.guardian import IntegrityManifest, IntegrityReport, _hash_beneath_root
from core.protection.sqlite_store import ARPSStateStore
from core.protection.state_machine import ARPSState

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_FINDINGS = frozenset({"HASH_MISMATCH", "CRITICAL_FILE_MISSING"})


class ARPSCleanupPlanError(ValueError):
    """Raised when cleanup ownership or integrity evidence is not sufficient."""


class ARPSCleanupAction(str, Enum):
    QUARANTINE_MISMATCHED_FILE = "quarantine_mismatched_file"
    RESTORE_MISSING_FILE = "restore_missing_file"


@dataclass(frozen=True, slots=True)
class ARPSCleanupItem:
    relative_path: str
    action: ARPSCleanupAction
    expected_sha256: str
    actual_sha256: str | None


@dataclass(frozen=True, slots=True)
class ARPSCleanupPlan:
    plan_id: str
    manifest_version: str
    manifest_payload_sha256: str
    state_sequence: int
    state_digest: str
    installation_root: str
    created_at: datetime
    items: tuple[ARPSCleanupItem, ...]
    digest: str

    def _canonical_payload(self) -> bytes:
        payload = {
            "domain": "axyron-arps-cleanup-plan-v1",
            "plan_id": self.plan_id,
            "manifest_version": self.manifest_version,
            "manifest_payload_sha256": self.manifest_payload_sha256,
            "state_sequence": self.state_sequence,
            "state_digest": self.state_digest,
            "installation_root": self.installation_root,
            "created_at": self.created_at.isoformat(),
            "items": [
                {
                    "relative_path": item.relative_path,
                    "action": item.action.value,
                    "expected_sha256": item.expected_sha256,
                    "actual_sha256": item.actual_sha256,
                }
                for item in self.items
            ],
        }
        return json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
        ).encode("utf-8")

    def verify_digest(self) -> bool:
        """Detect accidental or unsophisticated plan alteration before approval."""
        expected = hashlib.sha256(self._canonical_payload()).hexdigest()
        return hmac.compare_digest(expected, self.digest)


def _has_reparse_attribute(info) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _validate_owned_path(root: Path, relative_path: str, *, expect_missing: bool) -> None:
    """Check each existing component without following symlinks/reparse points."""
    current = root
    parts = PurePosixPath(relative_path).parts
    for index, part in enumerate(parts):
        current = current / part
        final = index == len(parts) - 1
        try:
            info = current.lstat()
        except FileNotFoundError:
            if final and expect_missing:
                return
            raise ARPSCleanupPlanError("manifest-owned path is missing or has a missing parent")
        if stat.S_ISLNK(info.st_mode) or _has_reparse_attribute(info):
            raise ARPSCleanupPlanError("manifest-owned path contains a symlink/reparse point")
        if final:
            if expect_missing:
                raise ARPSCleanupPlanError("missing-file finding no longer matches the installation")
            if not stat.S_ISREG(info.st_mode):
                raise ARPSCleanupPlanError("mismatched component is not a regular file")
        elif not stat.S_ISDIR(info.st_mode):
            raise ARPSCleanupPlanError("manifest-owned parent component is not a directory")


class ARPSCleanupPlanner:
    """Build a signed-manifest-bound cleanup plan; never execute it."""

    def build(
        self,
        *,
        report: IntegrityReport,
        manifest: IntegrityManifest,
        trusted_public_key: bytes | str,
        installation_root: str | Path,
        state_store: ARPSStateStore,
    ) -> ARPSCleanupPlan:
        if not isinstance(report, IntegrityReport) or not report.verified:
            raise ARPSCleanupPlanError("authenticated integrity report is required")
        if not isinstance(manifest, IntegrityManifest):
            raise TypeError("manifest must be an IntegrityManifest")
        if report.manifest_version != manifest.version:
            raise ARPSCleanupPlanError("integrity report and signed manifest versions do not match")
        try:
            signature_bytes = base64.b64decode(manifest.signature, validate=True)
        except (ValueError, TypeError):
            raise ARPSCleanupPlanError("integrity manifest signature is malformed") from None
        if len(signature_bytes) != 64 or base64.b64encode(signature_bytes).decode("ascii") != manifest.signature:
            raise ARPSCleanupPlanError("integrity manifest signature is not canonical Ed25519")
        if not manifest.verify_signature(trusted_public_key):
            raise ARPSCleanupPlanError("integrity manifest signature is not trusted")
        if not report.findings:
            raise ARPSCleanupPlanError("cleanup plan requires at least one verified integrity finding")
        if not isinstance(state_store, ARPSStateStore):
            raise TypeError("state_store must be an ARPSStateStore")
        try:
            current_state, state_sequence, state_digest = state_store.snapshot()
        except Exception:
            raise ARPSCleanupPlanError("persistent ARPS state could not be verified") from None
        if current_state not in {ARPSState.CLEANUP_PENDING, ARPSState.RECOVERY_PENDING}:
            raise ARPSCleanupPlanError("ARPS must be in CLEANUP_PENDING or RECOVERY_PENDING before planning")
        if not isinstance(installation_root, (str, Path)) or not str(installation_root).strip():
            raise ValueError("installation_root is required")

        root_input = Path(installation_root).expanduser()
        try:
            root_info = root_input.lstat()
        except OSError as exc:
            raise ARPSCleanupPlanError("installation root is unavailable") from exc
        if stat.S_ISLNK(root_info.st_mode) or _has_reparse_attribute(root_info):
            raise ARPSCleanupPlanError("installation root must not be a symlink/reparse point")
        try:
            root = root_input.resolve(strict=True)
        except OSError as exc:
            raise ARPSCleanupPlanError("installation root is unavailable") from exc
        if not root.is_dir():
            raise ARPSCleanupPlanError("installation root must be a directory")

        entries = {entry.path: entry for entry in manifest.entries}
        findings_by_path = {}
        for finding in report.findings:
            if finding.reason not in _ALLOWED_FINDINGS:
                raise ARPSCleanupPlanError("integrity report contains a finding that is not safe to plan")
            if finding.path not in entries or finding.path in findings_by_path:
                raise ARPSCleanupPlanError("finding is not uniquely owned by the signed manifest")
            entry = entries[finding.path]
            if finding.expected_sha256 != entry.sha256:
                raise ARPSCleanupPlanError("finding expected hash does not match signed manifest")
            if finding.reason == "HASH_MISMATCH":
                if not isinstance(finding.actual_sha256, str) or not _SHA256.fullmatch(finding.actual_sha256):
                    raise ARPSCleanupPlanError("mismatch finding has no valid actual hash")
                if finding.actual_sha256 == entry.sha256:
                    raise ARPSCleanupPlanError("mismatch finding contradicts the signed manifest hash")
                action = ARPSCleanupAction.QUARANTINE_MISMATCHED_FILE
            else:
                if finding.actual_sha256 is not None:
                    raise ARPSCleanupPlanError("missing-file finding must not contain an actual hash")
                action = ARPSCleanupAction.RESTORE_MISSING_FILE
            _validate_owned_path(
                root, finding.path,
                expect_missing=action is ARPSCleanupAction.RESTORE_MISSING_FILE,
            )
            if action is ARPSCleanupAction.QUARANTINE_MISMATCHED_FILE:
                try:
                    observed_hash = _hash_beneath_root(root, finding.path)
                except (OSError, ValueError):
                    raise ARPSCleanupPlanError("mismatched component could not be revalidated safely") from None
                if observed_hash != finding.actual_sha256 or observed_hash == entry.sha256:
                    raise ARPSCleanupPlanError("integrity finding no longer matches the file on disk")
            findings_by_path[finding.path] = ARPSCleanupItem(
                relative_path=finding.path,
                action=action,
                expected_sha256=entry.sha256,
                actual_sha256=finding.actual_sha256,
            )

        items = tuple(findings_by_path[path] for path in sorted(findings_by_path))
        created_at = datetime.now(timezone.utc)
        plan_id = str(uuid4())
        manifest_payload_sha256 = hashlib.sha256(manifest.signing_payload()).hexdigest()
        unsigned_plan = ARPSCleanupPlan(
            plan_id=plan_id,
            manifest_version=manifest.version,
            manifest_payload_sha256=manifest_payload_sha256,
            state_sequence=state_sequence,
            state_digest=state_digest,
            installation_root=str(root),
            created_at=created_at,
            items=items,
            digest="",
        )
        return ARPSCleanupPlan(
            plan_id=unsigned_plan.plan_id,
            manifest_version=unsigned_plan.manifest_version,
            manifest_payload_sha256=unsigned_plan.manifest_payload_sha256,
            state_sequence=unsigned_plan.state_sequence,
            state_digest=unsigned_plan.state_digest,
            installation_root=unsigned_plan.installation_root,
            created_at=unsigned_plan.created_at,
            items=unsigned_plan.items,
            digest=hashlib.sha256(unsigned_plan._canonical_payload()).hexdigest(),
        )
