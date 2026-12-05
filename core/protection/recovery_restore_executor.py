"""Linux-only atomic restoration of missing files from signed releases.

The executor is fail-closed: it restores only files explicitly marked
RESTORE_MISSING_FILE by a plan bound to the current ARPS snapshot. It never
overwrites an existing installation path, extracts archives, downloads files,
deletes quarantine data, changes ARPS state, or re-enables a license.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from core.integrity.guardian import IntegrityManifest
from core.protection.cleanup_plan import ARPSCleanupAction, ARPSCleanupPlan
from core.protection.recovery_executor import (
    RecoveryExecutorError,
    _lock_installation,
    _unlock_installation,
    _open_absolute_directory_no_follow,
    _open_parent_directory,
    _rename_noreplace,
    _require_linux_renameat2,
)
from core.protection.recovery_journal import RecoveryExecutionJournal
from core.protection.recovery_manager import RecoveryManager
from core.protection.recovery_release import (
    RecoveryReleaseFile,
    RecoveryReleaseManifest,
    RecoveryReleaseManifestError,
)
from core.protection.sqlite_store import ARPSStateStore
from core.protection.state_machine import ARPSState


class RecoveryRestoreError(RuntimeError):
    """Raised when signed-release restoration cannot proceed safely."""


@dataclass(frozen=True, slots=True)
class RestoredFileResult:
    plan_id: str
    action_index: int
    relative_path: str
    sha256: str
    size: int
    mode: int
    status: str


def _hash_descriptor(descriptor: int) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    os.lseek(descriptor, 0, os.SEEK_SET)
    while True:
        chunk = os.read(descriptor, 1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        digest.update(chunk)
    os.lseek(descriptor, 0, os.SEEK_SET)
    return digest.hexdigest(), total


def _open_staged_file(root_fd: int, relative_path: str) -> int:
    parts = PurePosixPath(relative_path).parts
    current = os.dup(root_fd)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        for part in parts[:-1]:
            next_fd = os.open(part, flags, dir_fd=current)
            info = os.fstat(next_fd)
            if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o022:
                os.close(next_fd)
                raise RecoveryRestoreError("staged release parent must be a private non-writable directory")
            os.close(current)
            current = next_fd
        descriptor = os.open(
            parts[-1], os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
            dir_fd=current,
        )
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            os.close(descriptor)
            raise RecoveryRestoreError("staged release artifact must be a regular file without hard links")
        return descriptor
    except OSError as exc:
        raise RecoveryRestoreError("staged release path could not be opened without following links") from exc
    finally:
        os.close(current)


def _verify_descriptor(descriptor: int, entry: RecoveryReleaseFile) -> None:
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise RecoveryRestoreError("release artifact is not a private regular file")
    if info.st_size != entry.size:
        raise RecoveryRestoreError("release artifact size differs from signed metadata")
    digest, size = _hash_descriptor(descriptor)
    if size != entry.size or digest != entry.sha256:
        raise RecoveryRestoreError("release artifact hash or size differs from signed metadata")


def _write_all(destination_fd: int, chunk: bytes) -> None:
    view = memoryview(chunk)
    while view:
        written = os.write(destination_fd, view)
        if written <= 0:
            raise RecoveryRestoreError("short write while staging restored file")
        view = view[written:]


class ARPSReleaseRestoreExecutor:
    """Restore missing manifest-owned files using a verified signed release."""

    def __init__(
        self,
        *,
        state_store: ARPSStateStore,
        recovery_manager: RecoveryManager,
        journal: RecoveryExecutionJournal,
    ) -> None:
        if not isinstance(state_store, ARPSStateStore):
            raise TypeError("state_store must be an ARPSStateStore")
        if not isinstance(recovery_manager, RecoveryManager):
            raise TypeError("recovery_manager must be a RecoveryManager")
        if not isinstance(journal, RecoveryExecutionJournal):
            raise TypeError("journal must be a RecoveryExecutionJournal")
        self._state_store = state_store
        self._recovery_manager = recovery_manager
        self._journal = journal

    def restore_missing_files(
        self,
        plan: ARPSCleanupPlan,
        authorization_document: str | bytes,
        *,
        keyring_document: str | bytes,
        root_public_key: bytes | str,
        integrity_manifest: IntegrityManifest,
        integrity_manifest_public_key: bytes | str,
        release_manifest: RecoveryReleaseManifest,
        release_key_id: str,
        staging_root: str | Path,
        resume: bool = False,
    ) -> tuple[RestoredFileResult, ...]:
        if not sys.platform.startswith("linux") or os.name != "posix":
            raise RecoveryRestoreError("atomic release restoration is currently Linux-only")
        libc = _require_linux_renameat2()
        # Advisory lock coordinates cooperating restore, quarantine and rollback executors.
        if not isinstance(plan, ARPSCleanupPlan) or not plan.verify_digest() or not plan.items:
            raise RecoveryRestoreError("recovery plan is invalid or empty")
        if any(item.action is not ARPSCleanupAction.RESTORE_MISSING_FILE for item in plan.items):
            raise RecoveryRestoreError("restore executor accepts only missing-file actions")
        if not isinstance(integrity_manifest, IntegrityManifest):
            raise TypeError("integrity_manifest must be an IntegrityManifest")
        if not integrity_manifest.verify_signature(integrity_manifest_public_key):
            raise RecoveryRestoreError("trusted signed integrity manifest is required")
        if hashlib.sha256(integrity_manifest.signing_payload()).hexdigest() != plan.manifest_payload_sha256:
            raise RecoveryRestoreError("integrity manifest is not bound to the recovery plan")
        if not isinstance(release_manifest, RecoveryReleaseManifest):
            raise TypeError("release_manifest must be a RecoveryReleaseManifest")
        release_public_key = self._recovery_manager.resolve_release_key(
            keyring_document, root_public_key=root_public_key, key_id=release_key_id,
        )
        if not release_manifest.verify_signature(release_public_key, expected_key_id=release_key_id):
            raise RecoveryRestoreError("signed release manifest signature, key ID or validity window is invalid")
        if not release_manifest.verify_integrity_binding(integrity_manifest):
            raise RecoveryRestoreError("signed release does not exactly match the integrity manifest")
        release_files = {entry.path: entry for entry in release_manifest.files}
        integrity_files = {entry.path: entry for entry in integrity_manifest.entries}
        for item in plan.items:
            entry = integrity_files.get(item.relative_path)
            artifact = release_files.get(item.relative_path)
            if entry is None or artifact is None or entry.sha256 != item.expected_sha256:
                raise RecoveryRestoreError("restore plan item is not owned by both signed manifests")
            if item.actual_sha256 is not None:
                raise RecoveryRestoreError("missing-file plan item unexpectedly contains an actual hash")
        if type(resume) is not bool:
            raise TypeError("resume must be a boolean")

        from core.protection.recovery_release import verify_staged_release_file
        for item in plan.items:
            verify_staged_release_file(staging_root, release_files[item.relative_path])

        # Validate every destination parent before consuming the one-time
        # authorization nonce. A normal (non-resume) attempt must not burn
        # authorization merely because a target or deterministic temp exists.
        preflight_fd = -1
        try:
            preflight_fd = _open_absolute_directory_no_follow(plan.installation_root)
            for index, item in enumerate(plan.items):
                try:
                    parent_fd, target_name = _open_parent_directory(preflight_fd, item.relative_path)
                except OSError as exc:
                    raise RecoveryRestoreError(
                        "restore destination parent cannot be opened without following links; authorization was not consumed"
                    ) from exc
                try:
                    temporary_name = f".axyron-restore-{plan.plan_id}-{index:06d}.tmp"
                    if not resume:
                        for candidate in (target_name, temporary_name):
                            try:
                                os.stat(candidate, dir_fd=parent_fd, follow_symlinks=False)
                            except FileNotFoundError:
                                continue
                            raise RecoveryRestoreError(
                                "restore destination or temporary path already exists; authorization was not consumed"
                            )
                finally:
                    os.close(parent_fd)
        finally:
            if preflight_fd >= 0:
                os.close(preflight_fd)

        release_digest = release_manifest.release_digest
        if resume:
            authorization, journal_snapshot = self._recovery_manager.resume_or_renew_authorization(
                plan, authorization_document,
                keyring_document=keyring_document, root_public_key=root_public_key,
                journal=self._journal,
                expected_release_digest=release_digest,
            )
        else:
            authorization, journal_snapshot = self._recovery_manager.authorize_and_journal_plan(
                plan, authorization_document,
                keyring_document=keyring_document, root_public_key=root_public_key,
                journal=self._journal,
                expected_release_digest=release_digest,
            )
        if (
            journal_snapshot.plan_digest != plan.digest
            or journal_snapshot.state_sequence != plan.state_sequence
            or len(journal_snapshot.actions) != len(plan.items)
        ):
            raise RecoveryRestoreError("durable journal does not match the authorized restore plan")

        staging_fd = -1
        install_fd = -1
        installation_locked = False
        results: list[RestoredFileResult] = []
        try:
            staging_fd = _open_absolute_directory_no_follow(str(Path(staging_root).expanduser()))
            install_fd = _open_absolute_directory_no_follow(plan.installation_root)
            _lock_installation(install_fd)
            installation_locked = True
            if self._state_store.snapshot() != (
                ARPSState.RECOVERY_PENDING, plan.state_sequence, plan.state_digest,
            ):
                raise RecoveryRestoreError("ARPS state changed while waiting for the installation recovery lock")
            for index, item in enumerate(plan.items):
                now = datetime.now(timezone.utc)
                if now < authorization.issued_at or now >= authorization.expires_at:
                    raise RecoveryRestoreError("recovery authorization expired during restoration")
                state_snapshot = self._state_store.snapshot()
                if state_snapshot != (
                    ARPSState.RECOVERY_PENDING, plan.state_sequence, plan.state_digest,
                ):
                    raise RecoveryRestoreError("ARPS state changed during file restoration")

                action = self._journal.snapshot(plan.plan_id).actions[index]
                if (
                    action.relative_path != item.relative_path
                    or action.expected_sha256 != item.expected_sha256
                    or action.action != ARPSCleanupAction.RESTORE_MISSING_FILE.value
                ):
                    raise RecoveryRestoreError("journal action differs from the authorized restore plan")
                artifact = release_files[item.relative_path]
                target_parent_fd, target_name = _open_parent_directory(install_fd, item.relative_path)
                temporary_name = f".axyron-restore-{plan.plan_id}-{index:06d}.tmp"
                try:
                    self._restore_one(
                        libc, plan, index, item.relative_path, artifact,
                        staging_fd, target_parent_fd, target_name, temporary_name,
                        action.status, resume,
                    )
                    results.append(RestoredFileResult(
                        plan_id=plan.plan_id,
                        action_index=index,
                        relative_path=item.relative_path,
                        sha256=artifact.sha256,
                        size=artifact.size,
                        mode=artifact.mode,
                        status="verified",
                    ))
                finally:
                    os.close(target_parent_fd)
                after = self._state_store.snapshot()
                if after != state_snapshot:
                    raise RecoveryRestoreError("ARPS state changed during atomic restoration")
        finally:
            if install_fd >= 0:
                if installation_locked:
                    try:
                        _unlock_installation(install_fd)
                    except OSError:
                        pass
                os.close(install_fd)
            if staging_fd >= 0:
                os.close(staging_fd)
        self._journal.verify()
        return tuple(results)

    def _restore_one(
        self,
        libc,
        plan,
        index: int,
        relative_path: str,
        entry: RecoveryReleaseFile,
        staging_fd: int,
        target_parent_fd: int,
        target_name: str,
        temporary_name: str,
        journal_status: str,
        resume: bool,
    ) -> None:
        try:
            target_info = os.stat(target_name, dir_fd=target_parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            target_info = None
        try:
            temporary_info = os.stat(temporary_name, dir_fd=target_parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            temporary_info = None
        recorded_identity = self._journal.restored_identity(plan.plan_id, index)

        def identity_matches(info, digest: str, size: int) -> bool:
            return recorded_identity == {
                "device": info.st_dev,
                "inode": info.st_ino,
                "size": size,
                "mode": stat.S_IMODE(info.st_mode),
                "sha256": digest,
            }

        if target_info is not None:
            if not resume or journal_status not in {"started", "completed", "verified"}:
                raise RecoveryRestoreError("destination already exists; refusing to overwrite it")
            target_fd = os.open(
                target_name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                dir_fd=target_parent_fd,
            )
            try:
                info = os.fstat(target_fd)
                digest, size = _hash_descriptor(target_fd)
                if (
                    not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or digest != entry.sha256 or size != entry.size
                    or stat.S_IMODE(info.st_mode) != entry.mode
                    or not identity_matches(info, digest, size)
                ):
                    raise RecoveryRestoreError(
                        "existing destination does not match the signed artifact and journaled inode identity"
                    )
            finally:
                os.close(target_fd)
            if temporary_info is not None:
                raise RecoveryRestoreError("both restored destination and temporary file exist; manual reconciliation required")
            if journal_status == "started":
                self._journal.transition_action(plan.plan_id, index, "completed")
                self._journal.transition_action(plan.plan_id, index, "verified")
            elif journal_status == "completed":
                self._journal.transition_action(plan.plan_id, index, "verified")
            elif journal_status != "verified":
                raise RecoveryRestoreError("journal state cannot reconcile the existing destination")
            return

        if journal_status == "verified":
            raise RecoveryRestoreError("journal says verified but restored destination is missing")
        if journal_status == "completed" and temporary_info is None:
            raise RecoveryRestoreError("journal says completed but destination is missing")
        if recorded_identity is not None and temporary_info is None:
            raise RecoveryRestoreError("journaled restore inode is missing from both destination and temporary path")

        source_fd = _open_staged_file(staging_fd, entry.path)
        try:
            _verify_descriptor(source_fd, entry)
            if journal_status == "planned":
                self._journal.transition_action(plan.plan_id, index, "started")
                journal_status = "started"
            elif journal_status != "started":
                raise RecoveryRestoreError("journal action is not in an executable restore state")

            if temporary_info is not None:
                if not resume or journal_status != "started":
                    raise RecoveryRestoreError("unexpected temporary restore file; manual reconciliation required")
                temporary_fd = os.open(
                    temporary_name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                    dir_fd=target_parent_fd,
                )
                try:
                    info = os.fstat(temporary_fd)
                    digest, size = _hash_descriptor(temporary_fd)
                    if (
                        not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or digest != entry.sha256 or size != entry.size
                        or stat.S_IMODE(info.st_mode) != entry.mode
                        or not identity_matches(info, digest, size)
                    ):
                        raise RecoveryRestoreError(
                            "interrupted temporary file does not match its journaled inode identity"
                        )
                finally:
                    os.close(temporary_fd)
            else:
                temporary_fd = os.open(
                    temporary_name,
                    os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                    0o600,
                    dir_fd=target_parent_fd,
                )
                try:
                    while True:
                        chunk = os.read(source_fd, 1024 * 1024)
                        if not chunk:
                            break
                        _write_all(temporary_fd, chunk)
                    os.fchmod(temporary_fd, entry.mode)
                    os.fsync(temporary_fd)
                    info = os.fstat(temporary_fd)
                    digest, size = _hash_descriptor(temporary_fd)
                    if (
                        not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or digest != entry.sha256 or size != entry.size
                        or stat.S_IMODE(info.st_mode) != entry.mode
                    ):
                        raise RecoveryRestoreError("temporary restored file failed hash, size or mode verification")
                    self._journal.record_restored_identity(
                        plan.plan_id,
                        index,
                        device=info.st_dev,
                        inode=info.st_ino,
                        size=size,
                        mode=stat.S_IMODE(info.st_mode),
                        sha256=digest,
                    )
                    recorded_identity = {
                        "device": info.st_dev,
                        "inode": info.st_ino,
                        "size": size,
                        "mode": stat.S_IMODE(info.st_mode),
                        "sha256": digest,
                    }
                finally:
                    os.close(temporary_fd)

            _rename_noreplace(libc, target_parent_fd, temporary_name, target_parent_fd, target_name)
            os.fsync(target_parent_fd)
            final_fd = os.open(
                target_name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                dir_fd=target_parent_fd,
            )
            try:
                final_info = os.fstat(final_fd)
                digest, size = _hash_descriptor(final_fd)
                if (
                    not stat.S_ISREG(final_info.st_mode) or final_info.st_nlink != 1
                    or digest != entry.sha256 or size != entry.size
                    or stat.S_IMODE(final_info.st_mode) != entry.mode
                    or not identity_matches(final_info, digest, size)
                ):
                    raise RecoveryRestoreError("atomically restored file failed final content or inode verification")
            finally:
                os.close(final_fd)
            self._journal.transition_action(plan.plan_id, index, "completed")
            self._journal.transition_action(plan.plan_id, index, "verified")
        except OSError as exc:
            raise RecoveryRestoreError("safe atomic file restoration failed") from exc
        finally:
            os.close(source_fd)
