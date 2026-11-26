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
import hashlib
import hmac
import math
import os
import re
import signal
import stat
import sys
import tempfile
import time
import threading
import uuid
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Awaitable, Callable, Mapping, Sequence

from core.agent_runtime.base import TaskCancellationRequested
from core.agent_runtime.sandbox_policy import (
    PRODUCTION_SANDBOX_REQUIREMENTS,
    SandboxCapabilities,
    SandboxPlatform,
    SandboxPolicy,
    SandboxPolicyError,
    SandboxRequirement,
    SandboxNetworkMode,
    validate_capabilities,
    validate_runtime_contract,
)
from core.agent_runtime.cgroup_v2 import CgroupV2Usage


async def _await_task_shielded(task: asyncio.Task[None]) -> None:
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            continue
    await task


def _read_attestation_line(fd: int, *, max_bytes: int = 192) -> bytes:
    """Read one bounded newline-terminated launcher attestation without truncation."""
    chunks = bytearray()
    while len(chunks) < max_bytes:
        chunk = os.read(fd, min(64, max_bytes - len(chunks)))
        if not chunk:
            raise PermissionError("namespace launcher closed the attestation channel early")
        newline = chunk.find(b"\n")
        if newline >= 0:
            chunks.extend(chunk[:newline + 1])
            if newline + 1 != len(chunk):
                raise PermissionError("namespace launcher sent trailing attestation data")
            return bytes(chunks)
        chunks.extend(chunk)
    raise PermissionError("namespace launcher attestation exceeds the size limit")


class _CrossLoopSemaphore:
    def __init__(self, value: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError("semaphore value must be a positive integer")
        self._capacity = value
        self._available = value
        self._lock = threading.Lock()
        self._waiters = deque()

    async def acquire(self) -> None:
        ticket = object()
        with self._lock:
            self._waiters.append(ticket)
        try:
            while True:
                with self._lock:
                    if self._waiters[0] is ticket and self._available:
                        self._waiters.popleft()
                        self._available -= 1
                        return
                await asyncio.sleep(0.005)
        except BaseException:
            with self._lock:
                try:
                    self._waiters.remove(ticket)
                except ValueError:
                    pass
            raise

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
    cgroup_usage: CgroupV2Usage | None = None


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


def _close_fds_collect(*fds: int | None) -> list[BaseException]:
    """Close every supplied descriptor and return all close failures."""
    failures: list[BaseException] = []
    seen: set[int] = set()
    for fd in fds:
        if fd is None or fd in seen:
            continue
        seen.add(fd)
        try:
            os.close(fd)
        except BaseException as exc:
            failures.append(exc)
    return failures


async def _terminate_and_close_cgroup_safely(lease) -> None:
    async def dispose() -> None:
        failures: list[BaseException] = []
        try:
            await asyncio.to_thread(lease.terminate_and_wait_empty)
        except BaseException as exc:
            failures.append(exc)
        try:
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
    except asyncio.CancelledError as cancellation_error:
        outcome = await asyncio.gather(cleanup, return_exceptions=True)
        cleanup_error = outcome[0] if outcome else None
        if isinstance(cleanup_error, BaseException):
            raise BaseExceptionGroup(
                "cgroup cleanup failed while task cancellation was pending",
                [cancellation_error, cleanup_error],
            )
        raise


async def _create_cgroup_lease_safely(root: Path, identity: ProcessIdentity, limits):
    from core.agent_runtime.cgroup_v2 import CgroupV2Lease, CgroupV2Limits
    if not isinstance(limits, CgroupV2Limits):
        raise TypeError("cgroup limits must be a CgroupV2Limits instance")
    creation = asyncio.create_task(asyncio.to_thread(
        CgroupV2Lease.create, str(root), uuid.uuid4().hex, limits,
        workload_uid=identity.uid, workload_gid=identity.gid,
    ))
    try:
        return await asyncio.shield(creation)
    except asyncio.CancelledError as cancellation_error:
        result = await asyncio.gather(creation, return_exceptions=True)
        if result and isinstance(result[0], BaseException):
            raise BaseExceptionGroup(
                "cgroup creation failed while caller cancellation was pending",
                [cancellation_error, result[0]],
            )
        if result:
            try:
                await _terminate_and_close_cgroup_safely(result[0])
            except BaseException as cleanup_error:
                raise BaseExceptionGroup(
                    "cgroup cleanup failed while caller cancellation was pending",
                    [cancellation_error, cleanup_error],
                )
        raise


class RestrictedProcessRunner:
    """Run one exact allowlisted command in a private working directory on Linux."""

    _ENV_KEYS = frozenset({"LANG", "LC_ALL", "TZ"})

    def __init__(self, *, allowed_commands: frozenset[tuple[str, ...]],
                 limits: ProcessLimits = ProcessLimits(),
                 work_root: str | Path | None = None,
                 max_concurrent_processes: int = 2,
                 cgroup_root: str | Path | None = None,
                 workload_identity: ProcessIdentity | None = None,
                 cgroup_limits=None,
                 namespace_helper: str | Path | None = None,
                 trusted_rootfs: str | Path | None = None,
                 sandbox_policy: SandboxPolicy | None = None,
                 namespace_helper_sha256: str | None = None,
                 trusted_rootfs_sha256: str | None = None) -> None:
        if sys.platform != "linux":
            raise NotImplementedError(
                "resource-limited process execution is currently supported only on Linux"
            )
        if sandbox_policy is not None:
            required = sandbox_policy.requirements
            if not PRODUCTION_SANDBOX_REQUIREMENTS.issubset(required):
                raise SandboxPolicyError("production sandbox policy must require cgroup-v2, seccomp, private-filesystem and network-policy")
            if namespace_helper is None or trusted_rootfs is None:
                raise SandboxPolicyError("production sandbox policy requires the native namespace launcher and trusted rootfs")
            if sandbox_policy.read_only_root is None:
                raise SandboxPolicyError("production sandbox policy must identify the read-only trusted rootfs")
            if not sandbox_policy.writable_tmpfs:
                raise SandboxPolicyError("production sandbox policy must allow only the launcher-managed writable tmpfs paths")
            policy_root = sandbox_policy.read_only_root.expanduser().resolve(strict=True)
            configured_root = Path(trusted_rootfs).expanduser().resolve(strict=True)
            if policy_root != configured_root:
                raise SandboxPolicyError("sandbox policy read_only_root does not match the configured trusted rootfs")
            if cgroup_root is None or workload_identity is None:
                raise SandboxPolicyError("production sandbox policy requires delegated cgroup enforcement and a non-root workload identity")
            validate_capabilities(
                sandbox_policy,
                SandboxCapabilities(
                    platform=SandboxPlatform.LINUX,
                    enforced=PRODUCTION_SANDBOX_REQUIREMENTS,
                    helper_identity=namespace_helper_sha256,
                ),
            )
        if self._namespace_helper is not None and sandbox_policy is None:
            raise SandboxPolicyError(
                "namespace isolation requires an explicit SandboxPolicy; implicit production sandbox defaults are forbidden"
            )

        if not allowed_commands:
            raise ValueError("at least one exact command must be explicitly allowlisted")
        if (namespace_helper is None) != (trusted_rootfs is None):
            raise ValueError("namespace_helper and trusted_rootfs must be supplied together")

        self._namespace_helper = (
            str(Path(namespace_helper).expanduser().resolve(strict=True))
            if namespace_helper is not None else None
        )
        self._sandbox_policy = sandbox_policy
        self._trusted_rootfs = None
        if trusted_rootfs is not None:
            from core.agent_runtime.trusted_rootfs import validate_trusted_rootfs
            self._trusted_rootfs = str(validate_trusted_rootfs(trusted_rootfs))

        self._namespace_helper_sha256 = None
        self._trusted_rootfs_sha256 = None
        self._last_backend_evidence = None
        if self._namespace_helper is not None:
            if cgroup_root is None or workload_identity is None:
                raise ValueError("namespace isolation requires cgroup_root and a dedicated workload_identity")
            if os.geteuid() != 0:
                raise PermissionError("namespace isolation requires a root supervisor")
            if namespace_helper_sha256 is None or trusted_rootfs_sha256 is None:
                raise SandboxPolicyError(
                    "namespace isolation requires explicit helper and trusted-rootfs SHA-256 pins"
                )
            self._namespace_helper_sha256 = self._verify_file_sha256(
                self._namespace_helper, namespace_helper_sha256, executable=True
            )
            from core.agent_runtime.trusted_rootfs import fingerprint_trusted_rootfs
            actual_rootfs = fingerprint_trusted_rootfs(
                self._trusted_rootfs, supervisor_uid=os.geteuid()
            )
            if not hmac.compare_digest(actual_rootfs, trusted_rootfs_sha256):
                raise PermissionError("trusted rootfs fingerprint does not match trusted digest")
            self._trusted_rootfs_sha256 = actual_rootfs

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
        from core.agent_runtime.cgroup_v2 import CgroupV2Limits
        if cgroup_limits is not None and not isinstance(cgroup_limits, CgroupV2Limits):
            raise TypeError("cgroup_limits must be a CgroupV2Limits instance")
        self._cgroup_limits = cgroup_limits or CgroupV2Limits(
            memory_max_bytes=limits.memory_bytes
        )
        self._workload_identity = workload_identity
        if self._cgroup_root is not None:
            if workload_identity is None:
                raise ValueError("cgroup enforcement requires a dedicated non-root workload_identity")
            if os.geteuid() != 0:
                raise PermissionError("cgroup-enforced workload identity switching requires a privileged local service")
            if workload_identity.uid == os.geteuid():
                raise ValueError("workload identity must differ from the cgroup supervisor identity")
        self._process_slots = _CrossLoopSemaphore(max_concurrent_processes)
        self._work_root = self._prepare_work_root(work_root) if work_root else None

    @staticmethod
    def _verify_file_sha256(path: str, expected: str, *, executable: bool) -> str:
        if not isinstance(expected, str) or len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
            raise ValueError("expected SHA-256 must be lowercase hexadecimal")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise PermissionError("pinned artifact must be a regular file with one hard link")
            if before.st_uid != os.geteuid() or before.st_mode & 0o022:
                raise PermissionError("pinned artifact must be supervisor-owned and non-writable by group/other")
            if executable and not before.st_mode & 0o111:
                raise PermissionError("pinned helper must be executable")
            digest = hashlib.sha256()
            while chunk := os.read(fd, 1024 * 1024):
                digest.update(chunk)
            after = os.fstat(fd)
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise PermissionError("pinned helper changed during verification")
            actual = digest.hexdigest()
            if not hmac.compare_digest(actual, expected):
                raise PermissionError("pinned artifact SHA-256 does not match trusted digest")
            return actual
        finally:
            os.close(fd)

    @staticmethod
    def _open_verified_file_sha256(path: str, expected: str, *, executable: bool) -> int:
        """Open and hash one stable inode; the returned FD is the object to execute."""
        if not isinstance(expected, str) or len(expected) != 64 or any(
            c not in "0123456789abcdef" for c in expected
        ):
            raise ValueError("expected SHA-256 must be lowercase hexadecimal")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise PermissionError("pinned artifact must be a regular file with one hard link")
            if before.st_uid != os.geteuid() or before.st_mode & 0o022:
                raise PermissionError("pinned artifact must be supervisor-owned and non-writable by group/other")
            if executable and not before.st_mode & 0o111:
                raise PermissionError("pinned helper must be executable")
            digest = hashlib.sha256()
            while chunk := os.read(fd, 1024 * 1024):
                digest.update(chunk)
            after = os.fstat(fd)
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise PermissionError("pinned artifact changed during descriptor verification")
            if not hmac.compare_digest(digest.hexdigest(), expected):
                raise PermissionError("pinned artifact SHA-256 does not match trusted digest")
            os.set_inheritable(fd, True)
            return fd
        except BaseException:
            os.close(fd)
            raise
    @property
    def limits(self) -> ProcessLimits:
        return self._limits

    @property
    def allowed_commands(self) -> frozenset[tuple[str, ...]]:
        return self._allowed

    @property
    def backend_evidence(self):
        """Evidence from the most recent namespace execution that passed runtime attestation."""
        return self._last_backend_evidence

    @staticmethod
    def _prepare_work_root(work_root: str | Path) -> Path:
        requested = Path(work_root).expanduser()
        if requested.is_symlink():
            raise ValueError("work_root must not be a symbolic link")
        requested.mkdir(parents=True, exist_ok=True, mode=0o700)
        resolved = requested.resolve(strict=True)
        metadata = resolved.stat(follow_symlinks=False)
        if not stat.S_ISDIR(metadata.st_mode):
            raise ValueError("work_root must be a directory")
        if hasattr(os, "getuid") and metadata.st_uid != os.getuid():
            raise PermissionError("work_root must be owned by the current user")
        if metadata.st_mode & 0o077:
            raise PermissionError("work_root must not grant group or other permissions")
        return resolved

    @staticmethod
    def _wrapper(limits: ProcessLimits, identity: ProcessIdentity | None) -> str:
        identity_code = ""
        if identity is not None:
            identity_code = (
                "os.setgroups([])\n"
                f"os.setresgid({identity.gid}, {identity.gid}, {identity.gid})\n"
                f"os.setresuid({identity.uid}, {identity.uid}, {identity.uid})\n"
                f"if os.geteuid() != {identity.uid} or os.getegid() != {identity.gid}: raise SystemExit(124)\n"
            )
        return (
            "import os, resource, sys\n"
            "gate_fd = int(sys.argv[2])\n"
            "target = sys.argv[3:]\n"
            "if not target: raise SystemExit(126)\n"
            f"resource.setrlimit(resource.RLIMIT_CPU, ({limits.cpu_seconds}, {limits.cpu_seconds}))\n"
            f"resource.setrlimit(resource.RLIMIT_AS, ({limits.memory_bytes}, {limits.memory_bytes}))\n"
            f"resource.setrlimit(resource.RLIMIT_FSIZE, ({limits.file_size_bytes}, {limits.file_size_bytes}))\n"
            f"resource.setrlimit(resource.RLIMIT_NOFILE, ({limits.open_files}, {limits.open_files}))\n"
            "resource.setrlimit(resource.RLIMIT_CORE, (0, 0))\n"
            "os.umask(0o077)\n"
            + identity_code +
            "gate = os.read(gate_fd, 1)\n"
            "os.close(gate_fd)\n"
            "if gate != b'G': raise SystemExit(125)\n"
            "os.execv(target[0], target)\n"
        )

    async def run(self, argv: Sequence[str], *, env: Mapping[str, str] | None = None,
                  input_data: bytes = b"", cancellation_check: Callable[[], Awaitable[bool]] | None = None) -> ProcessResult:
        async with self._process_slots:
            return await self._run_once(argv, env=env, input_data=input_data, cancellation_check=cancellation_check)

    async def _run_once(self, argv: Sequence[str], *, env: Mapping[str, str] | None = None,
                        input_data: bytes = b"", cancellation_check: Callable[[], Awaitable[bool]] | None = None) -> ProcessResult:
        if (not argv or not isinstance(argv[0], str) or not argv[0]
                or any(not isinstance(arg, str) or "\x00" in arg for arg in argv)):
            raise ValueError("argv must contain a non-empty executable and NUL-free strings")
        executable = str(Path(argv[0]).expanduser().resolve(strict=True))
        approved_command = (executable, *argv[1:])
        if approved_command not in self._allowed:
            raise PermissionError("exact command and arguments are not in the local allowlist")
        if not isinstance(input_data, bytes):
            raise TypeError("input_data must be bytes")
        if len(input_data) > self._limits.max_input_bytes:
            raise ValueError("input_data exceeds configured input budget")
        if env is not None and any(key not in self._ENV_KEYS or not isinstance(value, str) or "\x00" in value for key, value in env.items()):
            raise ValueError("environment contains a forbidden key or invalid value")
        child_env = {key: os.environ[key] for key in self._ENV_KEYS if key in os.environ}
        child_env.update(env or {})
        limits = self._limits
        lease = None
        helper_fd = None
        rootfs_fd = None
        started = time.monotonic()
        stdout_data = bytearray()
        stderr_data = bytearray()
        output_total = 0
        overflow = asyncio.Event()
        process: asyncio.subprocess.Process | None = None

        def terminate_group() -> None:
            if process is None:
                return
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        cancellation_observed = asyncio.Event()

        async def monitor_cancellation() -> None:
            if cancellation_check is None:
                return
            while process is not None and process.returncode is None:
                if await cancellation_check():
                    cancellation_observed.set()
                    terminate_group()
                    return
                await asyncio.sleep(0.05)

        async def drain(stream: asyncio.StreamReader, destination: bytearray) -> None:
            nonlocal output_total
            while True:
                chunk = await stream.read(65536)
                if not chunk:
                    return
                remaining = max(0, limits.max_output_bytes - output_total)
                if remaining:
                    destination.extend(chunk[:remaining])
                output_total += len(chunk)
                if output_total > limits.max_output_bytes:
                    overflow.set()
                    terminate_group()

        with tempfile.TemporaryDirectory(prefix="axyron-agent-", dir=self._work_root) as workdir:
            os.chmod(workdir, 0o700)
            if self._workload_identity is not None:
                os.chown(workdir, self._workload_identity.uid, self._workload_identity.gid)
                os.chmod(workdir, 0o700)
            if self._cgroup_root is not None:
                lease = await _create_cgroup_lease_safely(
                    self._cgroup_root, self._workload_identity, self._cgroup_limits
                )
            gate_read = gate_write = attest_read = attest_write = release_read = release_write = None
            try:
                gate_read, gate_write = os.pipe()
                attest_read, attest_write = os.pipe()
                release_read, release_write = os.pipe()
            except BaseException as creation_error:
                cleanup_errors = _close_fds_collect(
                    gate_read, gate_write, attest_read, attest_write, release_read, release_write
                )
                if lease is not None:
                    try:
                        await _terminate_and_close_cgroup_safely(lease)
                    except BaseException as exc:
                        cleanup_errors.append(exc)
                if cleanup_errors:
                    raise BaseExceptionGroup(
                        "pipe setup failed and resource cleanup was incomplete",
                        [creation_error, *cleanup_errors],
                    )
                raise
            try:
                if self._namespace_helper is not None:
                    helper_fd = self._open_verified_file_sha256(
                        self._namespace_helper, self._namespace_helper_sha256, executable=True
                    )
                    rootfs_fd = os.open(
                        self._trusted_rootfs,
                        os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                    )
                    rootfs_meta = os.fstat(rootfs_fd)
                    if (
                        not stat.S_ISDIR(rootfs_meta.st_mode)
                        or rootfs_meta.st_uid != os.geteuid()
                        or rootfs_meta.st_mode & 0o022
                    ):
                        raise PermissionError("trusted rootfs descriptor failed final ownership checks")
                    from core.agent_runtime.trusted_rootfs import fingerprint_trusted_rootfs
                    pinned_rootfs_digest = fingerprint_trusted_rootfs(
                        f"/proc/self/fd/{rootfs_fd}", supervisor_uid=os.geteuid()
                    )
                    if not hmac.compare_digest(pinned_rootfs_digest, self._trusted_rootfs_sha256):
                        raise PermissionError("pinned trusted rootfs descriptor fingerprint does not match trusted digest")
                process = await asyncio.create_subprocess_exec(
                    sys.executable, "-I", "-c",
                    self._wrapper(limits, None if self._namespace_helper is not None else self._workload_identity),
                    "--", str(gate_read),
                    *([
                        f"/proc/self/fd/{helper_fd}", "--rootfs-fd", str(rootfs_fd),
                        "--uid", str(self._workload_identity.uid),
                        "--gid", str(self._workload_identity.gid),
                        "--network", "deny-all", "--attest-fd", str(attest_write),
                        "--release-fd", str(release_read), "--",
                        executable, *argv[1:],
                    ] if self._namespace_helper is not None else [executable, *argv[1:]]),
                    cwd=workdir, env=child_env, stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                    start_new_session=True,
                    pass_fds=tuple(
                        fd for fd in (gate_read, attest_write, release_read, helper_fd, rootfs_fd)
                        if fd is not None
                    ),
                )
            except BaseException as spawn_error:
                cleanup_errors = _close_fds_collect(
                    gate_read, gate_write, attest_read, attest_write,
                    release_read, release_write, helper_fd, rootfs_fd,
                )
                helper_fd = None
                rootfs_fd = None
                if lease is not None:
                    try:
                        await _terminate_and_close_cgroup_safely(lease)
                    except BaseException as exc:
                        cleanup_errors.append(exc)
                if cleanup_errors:
                    raise BaseExceptionGroup(
                        "workload spawn failed and resource cleanup was incomplete",
                        [spawn_error, *cleanup_errors],
                    )
                raise
            parent_fd_errors = _close_fds_collect(
                gate_read, attest_write, release_read, helper_fd, rootfs_fd,
            )
            helper_fd = None
            rootfs_fd = None
            if parent_fd_errors:
                cleanup_errors = list(parent_fd_errors)
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except BaseException as exc:
                    cleanup_errors.append(exc)
                cleanup_errors.extend(_close_fds_collect(gate_write, attest_read, release_write))
                try:
                    await process.wait()
                except BaseException as exc:
                    cleanup_errors.append(exc)
                if lease is not None:
                    try:
                        await _terminate_and_close_cgroup_safely(lease)
                    except BaseException as exc:
                        cleanup_errors.append(exc)
                raise BaseExceptionGroup(
                    "workload parent descriptor closure failed; child was terminated",
                    cleanup_errors,
                )
            attach_task = None
            try:
                if lease is not None:
                    attach_task = asyncio.create_task(asyncio.to_thread(lease.attach_pre_exec_child, process.pid))
                    await asyncio.shield(attach_task)
                if os.write(gate_write, b"G") != 1:
                    raise OSError("failed to release the pre-exec child gate")
                if self._namespace_helper is not None:
                    try:
                        attestation = await asyncio.wait_for(
                            asyncio.to_thread(_read_attestation_line, attest_read),
                            timeout=min(5.0, limits.wall_time_seconds),
                        )
                    finally:
                        try:
                            os.close(attest_read)
                        except OSError:
                            pass
                    attestation_text = attestation.decode("ascii", errors="strict").strip()
                    attestation_match = re.fullmatch(
                        r"AXYRON-ISOLATION-V1 seccomp=2 landlock=5 userns=([1-9][0-9]*) netns=([1-9][0-9]*) mntns=([1-9][0-9]*) pidns=([1-9][0-9]*) cgroupns=([1-9][0-9]*)",
                        attestation_text,
                    )
                    if attestation_match is None:
                        raise PermissionError("namespace launcher did not provide the required kernel-state attestation")
                    # The helper is pinned, but the attestation must still prove that
                    # the child is actually in distinct namespaces from this supervisor.
                    # Linux exposes namespace identity through /proc/<pid>/ns/*; matching
                    # device/inode pairs mean two processes share that namespace.
                    namespace_names = ("user", "net", "mnt", "pid", "cgroup")
                    for namespace_name, reported_ino in zip(namespace_names, attestation_match.groups()):
                        try:
                            supervisor_ns = os.stat(f"/proc/self/ns/{namespace_name}")
                            child_ns = os.stat(f"/proc/{process.pid}/ns/{namespace_name}")
                        except OSError as exc:
                            raise PermissionError(
                                f"unable to verify {namespace_name} namespace isolation"
                            ) from exc
                        if (supervisor_ns.st_dev, supervisor_ns.st_ino) == (child_ns.st_dev, child_ns.st_ino):
                            raise PermissionError(
                                f"workload {namespace_name} namespace is shared with the supervisor"
                            )
                        if child_ns.st_ino != int(reported_ino):
                            raise PermissionError(
                                f"workload {namespace_name} namespace attestation does not match the child"
                            )
                    from core.agent_runtime.linux_isolation import LinuxIsolationBackendEvidence
                    backend_evidence = LinuxIsolationBackendEvidence(
                        namespace_helper_sha256=self._namespace_helper_sha256,
                        trusted_rootfs_sha256=self._trusted_rootfs_sha256,
                        cgroup_v2_attached=lease is not None,
                        seccomp_filter_installed=True,
                        private_mount_namespace=True,
                        private_network_namespace=True,
                        network_policy="deny-all",
                    )
                    validate_runtime_contract(
                        self._sandbox_policy,
                        helper_identity=backend_evidence.namespace_helper_sha256,
                        trusted_rootfs_identity=backend_evidence.trusted_rootfs_sha256,
                        cgroup_v2_attached=backend_evidence.cgroup_v2_attached,
                        seccomp_filter_installed=backend_evidence.seccomp_filter_installed,
                        private_mount_namespace=backend_evidence.private_mount_namespace,
                        private_network_namespace=backend_evidence.private_network_namespace,
                        network_policy=SandboxNetworkMode(backend_evidence.network_policy),
                        landlock_abi=backend_evidence.landlock_abi,
                    )
                    if os.write(release_write, b"G") != 1:
                        raise OSError("failed to release the attested namespace launcher")
                    try:
                        os.close(release_write)
                    except OSError:
                        pass
                    release_write = None
                    self._last_backend_evidence = backend_evidence
            except BaseException as setup_error:
                cleanup_errors = []
                if attach_task is not None:
                    outcomes = await asyncio.gather(attach_task, return_exceptions=True)
                    cleanup_errors.extend(
                        item for item in outcomes if isinstance(item, BaseException)
                    )
                cleanup_errors.extend(_close_fds_collect(gate_write, attest_read))
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except BaseException as exc:
                    cleanup_errors.append(exc)
                try:
                    await process.wait()
                except BaseException as exc:
                    cleanup_errors.append(exc)
                if lease is not None:
                    try:
                        await _terminate_and_close_cgroup_safely(lease)
                    except BaseException as exc:
                        cleanup_errors.append(exc)
                if cleanup_errors:
                    raise BaseExceptionGroup(
                        "workload setup failed and child/resource cleanup was incomplete",
                        [setup_error, *cleanup_errors],
                    )
                raise
            finally:
                try:
                    os.close(gate_write)
                except OSError:
                    pass
                try:
                    os.close(release_write)
                except OSError:
                    pass
                release_write = None
            assert process.stdout is not None and process.stderr is not None
            readers = [asyncio.create_task(drain(process.stdout, stdout_data)), asyncio.create_task(drain(process.stderr, stderr_data))]

            async def send_input() -> None:
                assert process is not None and process.stdin is not None
                try:
                    if input_data:
                        process.stdin.write(input_data)
                        await process.stdin.drain()
                except (BrokenPipeError, ConnectionResetError):
                    pass
                finally:
                    process.stdin.close()
                    try:
                        await process.stdin.wait_closed()
                    except (BrokenPipeError, ConnectionResetError):
                        pass

            input_writer = asyncio.create_task(send_input())
            cancellation_monitor = asyncio.create_task(monitor_cancellation())

            async def cleanup_process_group() -> None:
                terminate_group()
                await process.wait()
                cancellation_monitor.cancel()
                await asyncio.gather(cancellation_monitor, return_exceptions=True)
                input_writer.cancel()
                await asyncio.gather(input_writer, return_exceptions=True)
                await asyncio.gather(*readers, return_exceptions=True)
                if lease is not None:
                    await _terminate_and_close_cgroup_safely(lease)

            async def shielded_cleanup() -> None:
                cleanup_task = asyncio.create_task(cleanup_process_group())
                await _await_task_shielded(cleanup_task)

            try:
                await asyncio.wait_for(asyncio.gather(process.wait(), *readers, input_writer, cancellation_monitor), timeout=limits.wall_time_seconds)
            except asyncio.TimeoutError:
                await shielded_cleanup()
                raise TimeoutError("allowlisted process exceeded its wall-clock limit")
            except asyncio.CancelledError:
                await shielded_cleanup()
                raise
            except BaseException:
                await shielded_cleanup()
                raise
            cgroup_usage = None
            if lease is not None:
                try:
                    cgroup_usage = await asyncio.to_thread(lease.read_usage)
                finally:
                    # Counter failures must never leak a live cgroup or its FDs.
                    await _terminate_and_close_cgroup_safely(lease)
            if cancellation_observed.is_set():
                raise TaskCancellationRequested("subprocess stopped after cooperative cancellation")
            if overflow.is_set():
                raise ProcessLimitExceeded("process exceeded combined output limit")
            return ProcessResult(
                returncode=int(process.returncode),
                stdout=bytes(stdout_data),
                stderr=bytes(stderr_data),
                duration_seconds=time.monotonic() - started,
                cgroup_usage=cgroup_usage,
            )
