"""Restricted Linux subprocess runner with layered resource and isolation controls.

The default mode is rlimit/process-group enforcement only. Optional Linux
namespace mode adds a trusted rootfs, private mount/network/PID namespaces and
controlled writable filesystems through the native namespace launcher.

When cgroup enforcement is enabled, the runner requires a dedicated non-root
workload identity. The supervisor must remain a different identity so the
workload cannot satisfy the cgroup-v2 common-ancestor permission check needed
to migrate itself out of the delegated subtree.
"""
from __future__ import annotations

import asyncio
import os
import math
import signal
import stat
import sys
import tempfile
import time
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Awaitable, Callable, Mapping, Sequence

from core.agent_runtime.base import TaskCancellationRequested


class _CrossLoopSemaphore:
    """Cancellation-safe concurrency gate usable from multiple asyncio loops."""

    def __init__(self, value: int) -> None:
        if value < 1:
            raise ValueError("semaphore value must be positive")
        self._capacity = value
        self._available = value
        self._lock = threading.Lock()

    async def acquire(self) -> None:
        while True:
            with self._lock:
                if self._available:
                    self._available -= 1
                    return
            # Polling avoids binding an asyncio primitive to the first event loop.
            # Cancellation while queued consumes no slot.
            await asyncio.sleep(0.005)

    def release(self) -> None:
        with self._lock:
            if self._available >= self._capacity:
                raise ValueError("semaphore released too many times")
            self._available += 1

    async def __aenter__(self):
        await self.acquire()
        return self

    async def __aexit__(self, exc_type, exc, tb):
        self.release()


@dataclass(frozen=True, slots=True)
class ProcessLimits:
    cpu_seconds: int = 30
    memory_bytes: int = 512 * 1024 * 1024
    file_size_bytes: int = 16 * 1024 * 1024
    open_files: int = 64
    max_output_bytes: int = 1024 * 1024
    max_input_bytes: int = 64 * 1024
    wall_time_seconds: float = 60.0

    def __post_init__(self) -> None:
        for name in ("cpu_seconds", "memory_bytes", "file_size_bytes",
                     "open_files", "max_output_bytes", "max_input_bytes"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if (isinstance(self.wall_time_seconds, bool)
                or not isinstance(self.wall_time_seconds, (int, float))
                or not math.isfinite(self.wall_time_seconds)
                or self.wall_time_seconds <= 0):
            raise ValueError("wall_time_seconds must be positive")


@dataclass(frozen=True, slots=True)
class ProcessResult:
    returncode: int
    stdout: bytes
    stderr: bytes
    duration_seconds: float


@dataclass(frozen=True, slots=True)
class ProcessIdentity:
    """Dedicated non-root identity used for hostile or untrusted workloads."""

    uid: int
    gid: int

    def __post_init__(self) -> None:
        for name in ("uid", "gid"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if self.uid == 0 or self.gid == 0:
            raise ValueError("workload identity must be non-root")


class ProcessLimitExceeded(RuntimeError):
    """The child exceeded its combined stdout/stderr output budget."""


async def _terminate_and_close_cgroup_safely(lease) -> None:
    """Kill descendants and reap cgroup membership despite caller cancellation."""
    async def dispose() -> None:
        failures: list[BaseException] = []
        try:
            await asyncio.to_thread(lease.terminate_and_wait_empty)
        except BaseException as exc:
            failures.append(exc)
        try:
            # Attempt descriptor/lease cleanup even if kernel termination failed.
            # close() remains fail-closed when cgroup.procs is still populated.
            await asyncio.to_thread(lease.close)
        except BaseException as exc:
            failures.append(exc)
        if len(failures) == 1:
            raise failures[0]
        if failures:
            raise BaseExceptionGroup("cgroup termination and close both failed", failures)

    cleanup = asyncio.create_task(dispose())
    try:
        await asyncio.shield(cleanup)
    except asyncio.CancelledError:
        # Keep both kernel cleanup and descriptor release running to completion.
        await asyncio.gather(cleanup, return_exceptions=True)
        raise


async def _create_cgroup_lease_safely(root: Path, identity: ProcessIdentity):
    """Do not leak a lease when the awaiting task is cancelled during thread I/O."""
    from core.agent_runtime.cgroup_v2 import CgroupV2Lease

    creation = asyncio.create_task(asyncio.to_thread(
        CgroupV2Lease.create,
        str(root),
        uuid.uuid4().hex,
        workload_uid=identity.uid,
        workload_gid=identity.gid,
    ))
    try:
        return await asyncio.shield(creation)
    except asyncio.CancelledError:
        # to_thread cancellation does not stop the worker. Wait for its result,
        # then remove the lease before propagating cancellation.
        result = await asyncio.gather(creation, return_exceptions=True)
        if result and not isinstance(result[0], BaseException):
            await asyncio.to_thread(result[0].close)
        raise


class RestrictedProcessRunner:
    """Run one exact allowlisted command in a private working directory on Linux.

    The child receives CPU, address-space, file-size, file-descriptor and core
    dump limits. The process group is terminated on timeout, output overflow,
    or caller cancellation. No shell is used.
    """

    _ENV_KEYS = frozenset({"LANG", "LC_ALL", "TZ"})

    def __init__(self, *, allowed_commands: frozenset[tuple[str, ...]],
                 limits: ProcessLimits = ProcessLimits(),
                 work_root: str | Path | None = None,
                 max_concurrent_processes: int = 2,
                 cgroup_root: str | Path | None = None,
                 workload_identity: ProcessIdentity | None = None,
                 namespace_helper: str | Path | None = None,
                 trusted_rootfs: str | Path | None = None) -> None:
        if sys.platform != "linux":
            raise NotImplementedError(
                "resource-limited process execution is currently supported only on Linux"
            )
        if not allowed_commands:
            raise ValueError("at least one exact command must be explicitly allowlisted")
        if (namespace_helper is None) != (trusted_rootfs is None):
            raise ValueError("namespace_helper and trusted_rootfs must be supplied together")
        self._namespace_helper = (
            str(Path(namespace_helper).expanduser().resolve(strict=True))
            if namespace_helper is not None else None
        )
        if self._namespace_helper is not None:
            if cgroup_root is None or workload_identity is None:
                raise ValueError(
                    "namespace isolation requires cgroup_root and a dedicated workload_identity"
                )
            if os.geteuid() != 0:
                raise PermissionError("namespace isolation requires a root supervisor")
        self._trusted_rootfs = None
        if trusted_rootfs is not None:
            from core.agent_runtime.trusted_rootfs import validate_trusted_rootfs
            self._trusted_rootfs = str(validate_trusted_rootfs(trusted_rootfs))
        if self._namespace_helper is not None:
            helper_meta = os.stat(self._namespace_helper)
            rootfs_meta = os.stat(self._trusted_rootfs)
            if (not stat.S_ISREG(helper_meta.st_mode)
                    or helper_meta.st_uid != os.geteuid()
                    or helper_meta.st_mode & 0o022):
                raise PermissionError("namespace helper must be a private supervisor-owned file")
            if (not stat.S_ISDIR(rootfs_meta.st_mode)
                    or rootfs_meta.st_uid != os.geteuid()
                    or rootfs_meta.st_mode & 0o022):
                raise PermissionError("trusted rootfs must be a private supervisor-owned directory")

        if (isinstance(max_concurrent_processes, bool)
                or not isinstance(max_concurrent_processes, int)
                or max_concurrent_processes < 1):
            raise ValueError("max_concurrent_processes must be a positive integer")
        resolved: set[tuple[str, ...]] = set()
        for command in allowed_commands:
            if (not command or any(not isinstance(arg, str) or "\x00" in arg for arg in command)):
                raise ValueError("allowlisted commands must be non-empty NUL-free argument tuples")
            path = Path(command[0]).expanduser().resolve(strict=True)
            if not path.is_file() or not os.access(path, os.X_OK):
                raise ValueError("allowlisted command executable must be an executable file")
            resolved.add((str(path), *command[1:]))
        self._allowed = frozenset(resolved)
        self._limits = limits
        self._cgroup_root = Path(cgroup_root) if cgroup_root is not None else None
        self._workload_identity = workload_identity
        if self._cgroup_root is not None:
            if workload_identity is None:
                raise ValueError(
                    "cgroup enforcement requires a dedicated non-root workload_identity"
                )
            if os.geteuid() != 0:
                raise PermissionError(
                    "cgroup-enforced workload identity switching requires a privileged local service"
                )
            if workload_identity.uid == os.geteuid():
                raise ValueError("workload identity must differ from the cgroup supervisor identity")
        self._process_slots = _CrossLoopSemaphore(max_concurrent_processes)
        self._work_root = self._prepare_work_root(work_root) if work_root else None

