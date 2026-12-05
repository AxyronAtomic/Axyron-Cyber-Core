"""Linux-only, authorization-gated rollback of verified restored components.

Rollback is a reversible move into a private, installation-local namespace.
It never unlinks files, overwrites destinations, changes ARPS state, or
re-enables a license.
"""
from __future__ import annotations

import hashlib
import os
import stat
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re

from core.protection.cleanup_plan import ARPSCleanupAction, ARPSCleanupPlan
from core.protection.recovery_executor import (
    _open_absolute_directory_no_follow,
    _lock_installation,
    _unlock_installation,
    _open_parent_directory,
    _open_private_directory,
    _rename_noreplace,
    _require_linux_renameat2,
)
from core.protection.recovery_journal import RecoveryExecutionJournal
from core.protection.recovery_manager import RecoveryManager
from core.protection.sqlite_store import ARPSStateStore
from core.protection.state_machine import ARPSState


class RecoveryRollbackError(RuntimeError):
    """Raised when an authorized rollback cannot be performed safely."""


@dataclass(frozen=True, slots=True)
class RolledBackFileResult:
    plan_id: str
    action_index: int
    relative_path: str
    sha256: str
    status: str


_PLAN_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ROLLBACK_ROOT = ".axyron-rollback"


def _identity_matches(descriptor: int, expected: dict[str, int | str]) -> bool:
    info = os.fstat(descriptor)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_dev != expected["device"]
        or info.st_ino != expected["inode"]
        or info.st_size != expected["size"]
        or stat.S_IMODE(info.st_mode) != expected["mode"]
    ):
        return False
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
    return total == expected["size"] and digest.hexdigest() == expected["sha256"]


def _open_verified_file(parent_fd: int, name: str, expected: dict[str, int | str]) -> int:
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(name, flags, dir_fd=parent_fd)
    if not _identity_matches(descriptor, expected):
        os.close(descriptor)
        raise RecoveryRollbackError("rollback candidate does not match the exact journaled inode identity")
    return descriptor


class ARPSReleaseRollbackExecutor:
    """Move verified restored files out of the installation without deleting them."""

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

    def rollback_verified_files(
        self,
        plan: ARPSCleanupPlan,
        authorization_document: str | bytes,
        *,
        keyring_document: str | bytes,
        root_public_key: bytes | str,
        resume: bool = False,
        now: datetime | None = None,
    ) -> tuple[RolledBackFileResult, ...]:
        if not sys.platform.startswith("linux") or os.name != "posix":
            raise RecoveryRollbackError("atomic release rollback is currently Linux-only")
        # Import only after the platform gate: fcntl is unavailable on Windows,
        # but importing this module must remain safe on every supported platform.

        libc = _require_linux_renameat2()
        if not isinstance(plan, ARPSCleanupPlan) or not plan.verify_digest() or not plan.items:
            raise RecoveryRollbackError("rollback plan is invalid or empty")
        if not _PLAN_ID.fullmatch(plan.plan_id):
            raise RecoveryRollbackError("rollback plan ID is not a canonical UUID")
        if any(item.action is not ARPSCleanupAction.RESTORE_MISSING_FILE for item in plan.items):
            raise RecoveryRollbackError("rollback accepts only signed-release restore plans")
        if type(resume) is not bool:
            raise TypeError("resume must be a boolean")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        current = current.astimezone(timezone.utc)
        before = self._state_store.snapshot()
        if before != (ARPSState.RECOVERY_PENDING, plan.state_sequence, plan.state_digest):
            raise RecoveryRollbackError("ARPS state is not the exact RECOVERY_PENDING snapshot for this plan")

        install_fd = -1
        installation_locked = False
        try:
            install_fd = _open_absolute_directory_no_follow(plan.installation_root)
            # Serialize cooperating rollback executors across processes. The
            # lock is advisory and does not defend against hostile same-UID
            # processes that deliberately ignore it.
            _lock_installation(install_fd)
            installation_locked = True
            if self._state_store.snapshot() != before:
                raise RecoveryRollbackError("ARPS state changed while waiting for the installation rollback lock")
            preflight = []
            for index, item in enumerate(plan.items):
                identity = self._journal.restored_identity(plan.plan_id, index)
                action = self._journal.snapshot(plan.plan_id).actions[index]
                if (
                    identity is None
                    or action.status != "verified"
                    or action.action != ARPSCleanupAction.RESTORE_MISSING_FILE.value
                    or action.relative_path != item.relative_path
                    or action.expected_sha256 != item.expected_sha256
                ):
                    raise RecoveryRollbackError("every rollback target must have a verified journaled inode identity")
                parent_fd, target_name = _open_parent_directory(install_fd, item.relative_path)
                preflight.append((index, item, identity, parent_fd, target_name))
            try:
                for index, item, identity, parent_fd, target_name in preflight:
                    state = self._journal.rollback_state(plan.plan_id, index)
                    destination = f"action-{index:06d}.rollback"
                    try:
                        source_info = os.stat(target_name, dir_fd=parent_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        source_info = None
                    namespace_info = None
                    try:
                        namespace_info = os.stat(_ROLLBACK_ROOT, dir_fd=install_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    if namespace_info is not None and (
                        not stat.S_ISDIR(namespace_info.st_mode) or stat.S_ISLNK(namespace_info.st_mode)
                    ):
                        raise RecoveryRollbackError("rollback namespace is not a real directory")
                    if source_info is None and state == "none" and not resume:
                        raise RecoveryRollbackError("verified restore target is missing before rollback")
                    if source_info is not None:
                        descriptor = _open_verified_file(parent_fd, target_name, identity)
                        os.close(descriptor)
                    if state == "none" and not resume:
                        continue
                    # A resume may observe either side of the atomic move. The
                    # exact inode is checked again immediately before/after rename.
                    if namespace_info is not None:
                        namespace_fd = _open_private_directory(install_fd, _ROLLBACK_ROOT)
                        try:
                            try:
                                plan_info = os.stat(plan.plan_id, dir_fd=namespace_fd, follow_symlinks=False)
                            except FileNotFoundError:
                                plan_info = None
                            # Preflight must be read-only: do not create the
                            # per-plan rollback directory until authorization
                            # has been accepted and its challenge consumed.
                            if plan_info is not None:
                                if not stat.S_ISDIR(plan_info.st_mode) or stat.S_ISLNK(plan_info.st_mode):
                                    raise RecoveryRollbackError("rollback plan namespace is not a real directory")
                                plan_fd = _open_private_directory(namespace_fd, plan.plan_id)
                                try:
                                    try:
                                        destination_info = os.stat(destination, dir_fd=plan_fd, follow_symlinks=False)
                                    except FileNotFoundError:
                                        destination_info = None
                                    if destination_info is not None:
                                        dest_fd = _open_verified_file(plan_fd, destination, identity)
                                        os.close(dest_fd)
                                finally:
                                    os.close(plan_fd)
                        finally:
                            os.close(namespace_fd)
            finally:
                # Keep parent descriptors open through authorization and execution.
                pass

            if resume:
                authorization = self._recovery_manager.resume_or_renew_rollback_authorization(
                    plan, authorization_document,
                    keyring_document=keyring_document,
                    root_public_key=root_public_key,
                    journal=self._journal,
                    now=current,
                )
            else:
                authorization = self._recovery_manager.authorize_rollback(
                    plan, authorization_document,
                    keyring_document=keyring_document,
                    root_public_key=root_public_key,
                    journal=self._journal,
                    now=current,
                )

            namespace_fd = _open_private_directory(install_fd, _ROLLBACK_ROOT)
            try:
                plan_fd = _open_private_directory(namespace_fd, plan.plan_id)
                try:
                    os.fsync(namespace_fd)
                    results = []
                    execution_started = time.monotonic()
                    for index, item, identity, parent_fd, target_name in preflight:
                        # Honor the injected UTC clock used by deterministic
                        # recovery tests while still accounting for elapsed
                        # wall time during a potentially long multi-file move.
                        now_check = current + timedelta(
                            seconds=max(0.0, time.monotonic() - execution_started),
                        )
                        if now_check < authorization.issued_at or now_check >= authorization.expires_at:
                            raise RecoveryRollbackError("rollback authorization expired during execution")
                        state_snapshot = self._state_store.snapshot()
                        if state_snapshot != before:
                            raise RecoveryRollbackError("ARPS state changed during rollback execution")
                        destination = f"action-{index:06d}.rollback"
                        rollback_state = self._journal.rollback_state(plan.plan_id, index)
                        try:
                            source_info = os.stat(target_name, dir_fd=parent_fd, follow_symlinks=False)
                        except FileNotFoundError:
                            source_info = None
                        try:
                            destination_info = os.stat(destination, dir_fd=plan_fd, follow_symlinks=False)
                        except FileNotFoundError:
                            destination_info = None

                        if source_info is not None and destination_info is not None:
                            raise RecoveryRollbackError("both installation and rollback destinations exist; manual reconciliation required")
                        if source_info is None and destination_info is None:
                            raise RecoveryRollbackError("journaled rollback inode is missing from both locations")

                        if destination_info is not None:
                            dest_fd = _open_verified_file(plan_fd, destination, identity)
                            os.close(dest_fd)
                            if rollback_state == "none":
                                raise RecoveryRollbackError("rollback destination exists without a durable intent")
                            if rollback_state == "intent":
                                self._journal.record_rollback_moved(plan.plan_id, index)
                                rollback_state = "moved"
                        else:
                            if rollback_state == "completed" or rollback_state == "moved":
                                raise RecoveryRollbackError("journal records a moved inode but rollback storage is empty")
                            source_fd = _open_verified_file(parent_fd, target_name, identity)
                            os.close(source_fd)
                            if rollback_state == "none":
                                self._journal.record_rollback_intent(plan.plan_id, index)
                                rollback_state = "intent"
                            _rename_noreplace(libc, parent_fd, target_name, plan_fd, destination)
                            os.fsync(parent_fd)
                            os.fsync(plan_fd)
                            try:
                                moved_fd = _open_verified_file(plan_fd, destination, identity)
                                os.close(moved_fd)
                            except Exception:
                                # Never overwrite a concurrent replacement. Restore
                                # the moved object only if the original name is free.
                                try:
                                    _rename_noreplace(libc, plan_fd, destination, parent_fd, target_name)
                                    os.fsync(parent_fd)
                                    os.fsync(plan_fd)
                                except Exception:
                                    pass
                                raise
                            self._journal.record_rollback_moved(plan.plan_id, index)
                            rollback_state = "moved"

                        if rollback_state == "moved":
                            self._journal.record_rollback_completed(plan.plan_id, index)
                        final_state = self._state_store.snapshot()
                        if final_state != before:
                            raise RecoveryRollbackError("ARPS state changed after moving a rollback component")
                        results.append(RolledBackFileResult(
                            plan_id=plan.plan_id,
                            action_index=index,
                            relative_path=item.relative_path,
                            sha256=str(identity["sha256"]),
                            status="completed",
                        ))
                    self._journal.verify()
                    return tuple(results)
                finally:
                    os.close(plan_fd)
            finally:
                os.close(namespace_fd)
        except RecoveryRollbackError:
            raise
        except Exception as exc:
            raise RecoveryRollbackError("rollback stopped safely; manual reconciliation may be required") from exc
        finally:
            for entry in locals().get("preflight", []):
                try:
                    os.close(entry[3])
                except OSError:
                    pass
            if install_fd >= 0:
                if installation_locked:
                    try:
                        _unlock_installation(install_fd)
                    except OSError:
                        pass
                os.close(install_fd)
