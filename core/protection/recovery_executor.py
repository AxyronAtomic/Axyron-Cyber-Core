"""Fail-closed Linux quarantine executor for signed ARPS cleanup plans.

Only quarantine of manifest-owned, hash-mismatched regular files is supported.
Missing-file restoration and non-Linux execution are deliberately rejected.
The executor never deletes quarantined data.
"""
from __future__ import annotations

import ctypes
import errno
import hashlib
import os
import re
import stat
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from core.integrity.guardian import IntegrityManifest
from core.protection.cleanup_plan import ARPSCleanupAction, ARPSCleanupPlan
from core.protection.recovery_journal import RecoveryExecutionJournal
from core.protection.recovery_manager import RecoveryManager
from core.protection.sqlite_store import ARPSStateStore
from core.protection.state_machine import ARPSState


class RecoveryExecutorError(RuntimeError):
    """Raised when a recovery operation cannot be performed safely."""


@dataclass(frozen=True, slots=True)
class QuarantineResult:
    plan_id: str
    action_index: int
    relative_path: str
    quarantine_relative_path: str
    sha256: str
    status: str


_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_QUARANTINE_ROOT = ".axyron-quarantine"


def _lock_installation(directory_fd: int) -> None:
    """Acquire the cooperative exclusive lock for an open installation directory."""
    import fcntl

    if not stat.S_ISDIR(os.fstat(directory_fd).st_mode):
        raise RecoveryExecutorError("installation lock descriptor must reference a directory")
    fcntl.flock(directory_fd, fcntl.LOCK_EX)


def _unlock_installation(directory_fd: int) -> None:
    """Release a lock acquired by _lock_installation."""
    import fcntl

    fcntl.flock(directory_fd, fcntl.LOCK_UN)


def _require_linux_renameat2() -> ctypes.CDLL:
    if not sys.platform.startswith("linux") or os.name != "posix":
        raise RecoveryExecutorError("file recovery executor is currently supported only on Linux")
    if os.open not in getattr(os, "supports_dir_fd", set()):
        raise RecoveryExecutorError("platform lacks descriptor-relative file operations")
    libc = ctypes.CDLL(None, use_errno=True)
    if not hasattr(libc, "renameat2"):
        raise RecoveryExecutorError("kernel/libc does not expose atomic renameat2")
    return libc


def _rename_noreplace(libc: ctypes.CDLL, source_fd: int, source: str, target_fd: int, target: str) -> None:
    operation = libc.renameat2
    operation.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    operation.restype = ctypes.c_int
    result = operation(source_fd, os.fsencode(source), target_fd, os.fsencode(target), 1)
    if result != 0:
        error = ctypes.get_errno()
        if error == errno.EEXIST:
            raise RecoveryExecutorError("quarantine destination already exists")
        raise OSError(error, os.strerror(error), source)


def _open_absolute_directory_no_follow(path: str) -> int:
    candidate = Path(path)
    if not candidate.is_absolute() or ".." in candidate.parts or os.path.normpath(str(candidate)) != str(candidate):
        raise RecoveryExecutorError("installation root must be an absolute normalized path without traversal")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    current = os.open("/", flags)
    try:
        for part in candidate.parts[1:]:
            next_fd = os.open(part, flags, dir_fd=current)
            os.close(current)
            current = next_fd
        info = os.fstat(current)
        if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o022:
            raise RecoveryExecutorError("installation root must be a directory not writable by group or others")
        return current
    except Exception:
        os.close(current)
        raise


def _open_parent_directory(root_fd: int, relative_path: str) -> tuple[int, str]:
    candidate = PurePosixPath(relative_path)
    if candidate.is_absolute() or not candidate.parts or any(part in {"", ".", ".."} for part in candidate.parts):
        raise RecoveryExecutorError("manifest path is not a safe relative POSIX path")
    if candidate.parts[0] == _QUARANTINE_ROOT:
        raise RecoveryExecutorError("manifest cannot target the reserved quarantine directory")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    current = os.dup(root_fd)
    try:
        for part in candidate.parts[:-1]:
            next_fd = os.open(part, flags, dir_fd=current)
            info = os.fstat(next_fd)
            if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o022:
                os.close(next_fd)
                raise RecoveryExecutorError("installation subdirectories must not be writable by group or others")
            os.close(current)
            current = next_fd
        return current, candidate.name
    except Exception:
        os.close(current)
        raise


def _open_private_directory(parent_fd: int, name: str) -> int:
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
    except FileExistsError:
        pass
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(name, flags, dir_fd=parent_fd)
    info = os.fstat(descriptor)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        os.close(descriptor)
        raise RecoveryExecutorError("quarantine directory is not private and owned by the current user")
    return descriptor


def _hash_fd(descriptor: int) -> str:
    digest = hashlib.sha256()
    os.lseek(descriptor, 0, os.SEEK_SET)
    while True:
        chunk = os.read(descriptor, 1024 * 1024)
        if not chunk:
            break
        digest.update(chunk)
    os.lseek(descriptor, 0, os.SEEK_SET)
    return digest.hexdigest()


class ARPSRecoveryExecutor:
    """Execute only the quarantining half of an already approved ARPS plan."""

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

    def execute_quarantine_plan(
        self,
        plan: ARPSCleanupPlan,
        authorization_document: str | bytes,
        *,
        keyring_document: str | bytes,
        root_public_key: bytes | str,
        manifest: IntegrityManifest,
        manifest_public_key: bytes | str,
        resume: bool = False,
    ) -> tuple[QuarantineResult, ...]:
        """Consume signed authority, journal intent, then atomically quarantine files.

        This operation is intentionally Linux-only. Set resume=True after a
        process interruption to re-verify the already-consumed signed authority.
        It does not restore missing files, delete quarantine contents, or
        re-enable a license.
        """
        libc = _require_linux_renameat2()
        # Advisory lock coordinates cooperating recovery executors.
        import fcntl
        if not isinstance(plan, ARPSCleanupPlan) or not plan.verify_digest() or not plan.items:
            raise RecoveryExecutorError("cleanup plan is invalid or empty")
        try:
            canonical_plan_id = str(uuid.UUID(plan.plan_id))
        except (ValueError, TypeError, AttributeError):
            raise RecoveryExecutorError("plan_id must be a canonical UUID") from None
        if canonical_plan_id != plan.plan_id:
            raise RecoveryExecutorError("plan_id must be a canonical UUID")
        if not isinstance(manifest, IntegrityManifest) or not manifest.verify_signature(manifest_public_key):
            raise RecoveryExecutorError("a valid signed integrity manifest is required")
        if hashlib.sha256(manifest.signing_payload()).hexdigest() != plan.manifest_payload_sha256:
            raise RecoveryExecutorError("signed manifest does not match the cleanup plan")
        manifest_entries = {entry.path: entry for entry in manifest.entries}
        if any(PurePosixPath(entry.path).parts[0] == _QUARANTINE_ROOT for entry in manifest.entries):
            raise RecoveryExecutorError("signed manifest must not claim the reserved quarantine namespace")
        if not all(item.action is ARPSCleanupAction.QUARANTINE_MISMATCHED_FILE for item in plan.items):
            raise RecoveryExecutorError("plan includes unsupported actions; no authorization was consumed")
        for item in plan.items:
            entry = manifest_entries.get(item.relative_path)
            if entry is None or entry.sha256 != item.expected_sha256:
                raise RecoveryExecutorError("plan item is not owned by the supplied signed manifest")
            if not isinstance(item.actual_sha256, str) or not _SHA256.fullmatch(item.actual_sha256):
                raise RecoveryExecutorError("plan item has no valid observed file digest")
            if item.actual_sha256 == item.expected_sha256:
                raise RecoveryExecutorError("plan item does not represent a hash mismatch")

        if type(resume) is not bool:
            raise TypeError("resume must be a boolean")
        if resume:
            authorization, journal_snapshot = self._recovery_manager.resume_or_renew_authorization(
                plan,
                authorization_document,
                keyring_document=keyring_document,
                root_public_key=root_public_key,
                journal=self._journal,
            )
        else:
            authorization, journal_snapshot = self._recovery_manager.authorize_and_journal_plan(
                plan,
                authorization_document,
                keyring_document=keyring_document,
                root_public_key=root_public_key,
                journal=self._journal,
            )
        if journal_snapshot.plan_digest != plan.digest or journal_snapshot.state_sequence != plan.state_sequence:
            raise RecoveryExecutorError("durable journal does not match the authorized plan")

        root_fd = _open_absolute_directory_no_follow(plan.installation_root)
        results: list[QuarantineResult] = []
        installation_locked = False
        try:
            _lock_installation(root_fd)
            installation_locked = True
            if self._state_store.snapshot() != (
                ARPSState.RECOVERY_PENDING, plan.state_sequence, plan.state_digest,
            ):
                raise RecoveryExecutorError("ARPS state changed while waiting for the installation recovery lock")
            quarantine_root_fd = _open_private_directory(root_fd, _QUARANTINE_ROOT)
            try:
                quarantine_plan_fd = _open_private_directory(quarantine_root_fd, str(uuid.UUID(plan.plan_id)))
                try:
                    for index, item in enumerate(plan.items):
                        current = datetime.now(timezone.utc)
                        if current.tzinfo is None or current.utcoffset() is None:
                            raise RecoveryExecutorError("execution time must be timezone-aware")
                        current = current.astimezone(timezone.utc)
                        if current < authorization.issued_at or current >= authorization.expires_at:
                            raise RecoveryExecutorError("recovery authorization expired during execution")
                        state, sequence, state_digest = self._state_store.snapshot()
                        if (state, sequence, state_digest) != (
                            ARPSState.RECOVERY_PENDING, plan.state_sequence, plan.state_digest,
                        ):
                            raise RecoveryExecutorError("ARPS state changed during file recovery")

                        source_parent_fd, source_name = _open_parent_directory(root_fd, item.relative_path)
                        target_name = f"{index:06d}-{Path(source_name).name}"
                        try:
                            self._execute_one(
                                libc, plan, index, item, source_parent_fd, source_name,
                                quarantine_plan_fd, target_name,
                            )
                        finally:
                            os.close(source_parent_fd)
                        results.append(QuarantineResult(
                            plan_id=plan.plan_id,
                            action_index=index,
                            relative_path=item.relative_path,
                            quarantine_relative_path=f"{_QUARANTINE_ROOT}/{plan.plan_id}/{target_name}",
                            sha256=item.actual_sha256,
                            status="verified",
                        ))
                finally:
                    os.close(quarantine_plan_fd)
            finally:
                os.close(quarantine_root_fd)
        finally:
            if installation_locked:
                try:
                    _unlock_installation(root_fd)
                except OSError:
                    pass
            os.close(root_fd)
        self._journal.verify()
        return tuple(results)

    def _execute_one(
        self,
        libc: ctypes.CDLL,
        plan: ARPSCleanupPlan,
        index: int,
        item,
        source_parent_fd: int,
        source_name: str,
        quarantine_plan_fd: int,
        target_name: str,
    ) -> None:
        snapshot = self._journal.snapshot(plan.plan_id)
        action = snapshot.actions[index]
        if action.relative_path != item.relative_path or action.expected_sha256 != item.expected_sha256:
            raise RecoveryExecutorError("journal action differs from the authorized plan")

        target_info = None
        try:
            target_info = os.stat(target_name, dir_fd=quarantine_plan_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        try:
            source_info = os.stat(source_name, dir_fd=source_parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            source_info = None

        if target_info is not None:
            if source_info is not None:
                raise RecoveryExecutorError("both source and quarantine target exist; manual reconciliation required")
            target_fd = os.open(
                target_name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                dir_fd=quarantine_plan_fd,
            )
            try:
                info = os.fstat(target_fd)
                if not stat.S_ISREG(info.st_mode) or _hash_fd(target_fd) != item.actual_sha256:
                    raise RecoveryExecutorError("existing quarantine object does not match the authorized file")
            finally:
                os.close(target_fd)
            if action.status == "started":
                self._journal.transition_action(plan.plan_id, index, "completed")
                self._journal.transition_action(plan.plan_id, index, "verified")
            elif action.status == "completed":
                self._journal.transition_action(plan.plan_id, index, "verified")
            elif action.status != "verified":
                raise RecoveryExecutorError("quarantine target exists without a recoverable journal state")
            return

        if source_info is None:
            raise RecoveryExecutorError("both source and quarantine target are missing")
        if not stat.S_ISREG(source_info.st_mode) or stat.S_ISLNK(source_info.st_mode):
            raise RecoveryExecutorError("source is not a regular non-symlink file")
        file_fd = os.open(
            source_name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
            dir_fd=source_parent_fd,
        )
        try:
            opened_info = os.fstat(file_fd)
            named_info = os.stat(source_name, dir_fd=source_parent_fd, follow_symlinks=False)
            if not stat.S_ISREG(opened_info.st_mode) or opened_info.st_nlink != 1:
                raise RecoveryExecutorError("source must be a regular file without hard links")
            if (opened_info.st_dev, opened_info.st_ino) != (named_info.st_dev, named_info.st_ino):
                raise RecoveryExecutorError("source path changed while opening")
            if _hash_fd(file_fd) != item.actual_sha256:
                raise RecoveryExecutorError("source content no longer matches the authorized integrity finding")
            if action.status == "planned":
                self._journal.transition_action(plan.plan_id, index, "started")
            elif action.status != "started":
                raise RecoveryExecutorError("journal action is not in an executable state")

            _rename_noreplace(libc, source_parent_fd, source_name, quarantine_plan_fd, target_name)
            os.fsync(source_parent_fd)
            os.fsync(quarantine_plan_fd)
            moved_fd = -1
            try:
                moved_fd = os.open(
                    target_name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                    dir_fd=quarantine_plan_fd,
                )
                moved_info = os.fstat(moved_fd)
                if (moved_info.st_dev, moved_info.st_ino) != (opened_info.st_dev, opened_info.st_ino):
                    raise RecoveryExecutorError("quarantined object identity differs from the validated source")
                if _hash_fd(moved_fd) != item.actual_sha256:
                    raise RecoveryExecutorError("quarantined object digest differs from the validated source")
                state, sequence, state_digest = self._state_store.snapshot()
                if (state, sequence, state_digest) != (
                    ARPSState.RECOVERY_PENDING, plan.state_sequence, plan.state_digest,
                ):
                    raise RecoveryExecutorError("ARPS state changed during the quarantine operation")
            except Exception:
                # Undo an unexpected path substitution if the original name is still free.
                try:
                    _rename_noreplace(libc, quarantine_plan_fd, target_name, source_parent_fd, source_name)
                    os.fsync(quarantine_plan_fd)
                    os.fsync(source_parent_fd)
                except OSError:
                    pass
                raise
            finally:
                if moved_fd >= 0:
                    os.close(moved_fd)
            self._journal.transition_action(plan.plan_id, index, "completed")
            self._journal.transition_action(plan.plan_id, index, "verified")
        except Exception:
            # If a rename already happened, leave the durable state at "started";
            # the next invocation can reconcile the deterministic quarantine path.
            raise
        finally:
            os.close(file_fd)
