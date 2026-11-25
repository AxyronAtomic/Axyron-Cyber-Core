"""Fail-closed cgroup v2 leases for an administrator-delegated subtree."""
from __future__ import annotations

import ctypes
import errno
import math
import os
import re
import stat
import struct
import time
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import PurePosixPath

_REQUIRED = frozenset({"cpu", "memory", "pids"})
_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_CGROUP2_SUPER_MAGIC = 0x63677270


@contextmanager
def _managed_fd(fd: int):
    """Close an owned descriptor without hiding an earlier operation failure."""
    try:
        yield fd
    except BaseException as operation_error:
        try:
            os.close(fd)
        except BaseException as close_error:
            raise BaseExceptionGroup(
                "cgroup operation failed and descriptor close failed",
                [operation_error, close_error],
            )
        raise
    else:
        os.close(fd)


@dataclass(frozen=True, slots=True)
class CgroupV2Limits:
    cpu_quota_us: int = 100_000
    cpu_period_us: int = 100_000
    memory_max_bytes: int = 512 * 1024 * 1024
    pids_max: int = 64

    def __post_init__(self):
        for name in ("cpu_quota_us", "cpu_period_us", "memory_max_bytes", "pids_max"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        if self.cpu_quota_us > 1_000_000_000 or self.cpu_period_us > 1_000_000:
            raise ValueError("CPU quota/period exceeds safety ceiling")
        if self.memory_max_bytes < 16 * 1024 * 1024:
            raise ValueError("memory_max_bytes must be at least 16 MiB")
        if self.pids_max > 4096:
            raise ValueError("pids_max exceeds safety ceiling")


def _decode_mountinfo_field(value: str) -> str:
    return re.sub(r"\\(040|011|012|134)", lambda m: {
        "040": " ", "011": "\\t", "012": "\\n", "134": "\\\\"
    }[m.group(1)], value)


def _parse_mountinfo(text: str) -> list[tuple[str, str]]:
    """Return (mount_root, mount_point) for cgroup2 entries only."""
    mounts: list[tuple[str, str]] = []
    for line in text.splitlines():
        fields = line.split()
        try:
            separator = fields.index("-")
        except ValueError:
            continue
        if separator < 6 or len(fields) <= separator + 1 or fields[separator + 1] != "cgroup2":
            continue
        root = _decode_mountinfo_field(fields[3])
        mountpoint = _decode_mountinfo_field(fields[4])
        if not root.startswith("/") or not mountpoint.startswith("/"):
            continue
        if ".." in PurePosixPath(root).parts or ".." in PurePosixPath(mountpoint).parts:
            continue
        mounts.append((root, mountpoint))
    return mounts


def _statfs_type(fd: int) -> int:
    """Read Linux statfs.f_type for the already-open directory descriptor."""
    libc = ctypes.CDLL(None, use_errno=True)
    statfs = libc.statfs
    statfs.argtypes = (ctypes.c_char_p, ctypes.c_void_p)
    statfs.restype = ctypes.c_int
    buffer = ctypes.create_string_buffer(256)
    descriptor_path = f"/proc/self/fd/{fd}".encode("ascii")
    if statfs(descriptor_path, ctypes.byref(buffer)) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), descriptor_path.decode("ascii"))
    return struct.unpack_from("@l", buffer.raw, 0)[0]


def _verify_cgroup2_mount(fd: int, delegated_path: str,
                          mountinfo_path: str = "/proc/self/mountinfo") -> None:
    """Require the opened directory to reside on a real cgroup2 mount."""
    if _statfs_type(fd) != _CGROUP2_SUPER_MAGIC:
        raise PermissionError("delegated path is not on a cgroup2 filesystem")
    # Validate the directory actually held by fd, not the caller's pathname.
    # A directory can be renamed or detached after open(); trusting the original
    # string would let mount-table validation describe a different object.
    try:
        descriptor_path = os.readlink(f"/proc/self/fd/{fd}")
    except OSError as exc:
        raise PermissionError("cannot resolve the opened cgroup directory") from exc
    if descriptor_path.endswith(" (deleted)") or not descriptor_path.startswith("/"):
        raise PermissionError("opened cgroup directory is detached or unresolved")
    requested = PurePosixPath(os.path.normpath(descriptor_path))
    try:
        with open(mountinfo_path, "r", encoding="utf-8") as stream:
            mounts = _parse_mountinfo(stream.read())
    except OSError as exc:
        raise PermissionError("cannot verify the current cgroup mount table") from exc
    candidates = []
    for root, mountpoint_text in mounts:
        mountpoint = PurePosixPath(mountpoint_text)
        try:
            relative = requested.relative_to(mountpoint)
        except ValueError:
            continue
        candidates.append((len(mountpoint.parts), root, mountpoint, relative))
    if not candidates:
        raise PermissionError("delegated path is not beneath a cgroup2 mountpoint")
    _, mount_root, _, relative = max(candidates, key=lambda item: item[0])
    # A bind-mounted cgroup subtree is valid; the mount root plus relative
    # path must remain a normalized absolute cgroup hierarchy path.
    resolved_hierarchy = PurePosixPath(mount_root, *relative.parts)
    if not resolved_hierarchy.is_absolute() or ".." in resolved_hierarchy.parts:
        raise PermissionError("cgroup mount hierarchy could not be validated")


def _open_dir(path: str) -> int:
    p = PurePosixPath(path)
    if not p.is_absolute() or ".." in p.parts:
        raise ValueError("delegated cgroup path must be absolute and traversal-free")
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
    fd = os.open("/", flags)
    try:
        for part in p.parts[1:]:
            if part in ("", "."):
                continue
            nxt = os.open(part, flags | os.O_NOFOLLOW, dir_fd=fd)
            try:
                os.close(fd)
            except BaseException as close_error:
                try:
                    os.close(nxt)
                except BaseException as next_close_error:
                    raise BaseExceptionGroup(
                        "cgroup path traversal failed and next descriptor close failed",
                        [close_error, next_close_error],
                    )
                raise
            fd = nxt
        return fd
    except BaseException as traversal_error:
        try:
            os.close(fd)
        except BaseException as cleanup_error:
            raise BaseExceptionGroup(
                "cgroup path traversal failed and current descriptor close failed",
                [traversal_error, cleanup_error],
            )
        raise


def _read(fd: int, name: str) -> str:
    handle = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=fd)
    with _managed_fd(handle):
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise PermissionError(f"{name} is not a regular cgroup control")
        data = bytearray()
        while True:
            chunk = os.read(handle, 4096)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > 65536:
                raise ValueError("cgroup control exceeds read limit")
        return data.decode("ascii").strip()


def _mode_allows_write(mode: int, owner_uid: int, owner_gid: int,
                      workload_uid: int, workload_gid: int) -> bool:
    """Conservatively determine whether POSIX permissions may grant workload write access.

    The runner does not establish the workload's complete supplementary-group
    list at this boundary. If the workload is not the file owner, any group-write
    bit is therefore treated as writable: an unobserved supplementary group could
    match owner_gid even when workload_gid does not.
    """
    if workload_uid == owner_uid:
        return bool(mode & stat.S_IWUSR)
    return bool(mode & (stat.S_IWGRP | stat.S_IWOTH))


def _assert_workload_cannot_write(fd: int, name: str,
                                  workload_uid: int, workload_gid: int) -> None:
    """Fail closed if the workload identity can write a cgroup control file."""
    handle = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=fd)
    with _managed_fd(handle):
        metadata = os.fstat(handle)
        try:
            acl = os.getxattr(handle, "system.posix_acl_access")
        except OSError as exc:
            if exc.errno not in {
                errno.ENODATA,
                errno.ENOTSUP,
                getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
            }:
                raise PermissionError(
                    f"cannot establish ACL state for protected cgroup control {name}"
                ) from exc
        else:
            if acl:
                raise PermissionError(
                    f"protected cgroup control {name} has a POSIX access ACL; "
                    "workload write permissions cannot be proven from mode bits alone"
                )
        if _mode_allows_write(
            metadata.st_mode, metadata.st_uid, metadata.st_gid,
            workload_uid, workload_gid,
        ):
            raise PermissionError(
                f"workload identity has write access to protected cgroup control {name}"
            )


def _write(fd: int, name: str, value: str) -> None:
    handle = os.open(name, os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=fd)
    with _managed_fd(handle):
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise PermissionError(f"{name} is not a regular cgroup control")
        payload = value.encode("ascii")
        if os.write(handle, payload) != len(payload):
            raise OSError(f"short write to {name}")


@dataclass(frozen=True, slots=True)
class CgroupV2Usage:
    """Kernel-reported resource consumption for one agent cgroup."""

    cpu_usage_usec: int
    memory_current_bytes: int
    memory_peak_bytes: int | None
    pids_current: int
    pids_peak: int | None



def _cgroup_is_populated(fd: int) -> bool:
    """Read cgroup.events strictly and return its recursive populated state."""
    fields: dict[str, str] = {}
    for line in _read(fd, "cgroup.events").splitlines():
        parts = line.split()
        if (len(parts) != 2
                or not re.fullmatch(r"[a-z][a-z0-9_]*", parts[0])
                or not parts[1].isascii()
                or not parts[1].isdecimal()
                or parts[0] in fields):
            raise PermissionError("cgroup.events contains a malformed or duplicate field")
        fields[parts[0]] = parts[1]
    populated = fields.get("populated")
    if populated not in {"0", "1"}:
        raise PermissionError("cgroup.events has no valid populated state")
    return populated == "1"


def _read_optional_counter(fd: int, name: str) -> int | None:
    try:
        value = _read(fd, name)
    except FileNotFoundError:
        return None
    if not value.isascii() or not value.isdecimal():
        raise PermissionError(f"{name} contains an invalid kernel counter")
    return int(value)


def _read_process_identity(pid: int) -> tuple[int, int]:
    """Return (parent PID, start time) from procfs without trusting a reused PID."""
    path = f"/proc/{pid}/stat"
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        with _managed_fd(fd):
            chunks = bytearray()
            while True:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                chunks.extend(chunk)
                if len(chunks) > 16384:
                    raise PermissionError("process identity record exceeds read limit")
        record = chunks.decode("ascii")
    except (OSError, UnicodeError) as exc:
        raise PermissionError("cannot establish target process identity") from exc
    # comm (field 2) is parenthesized and may itself contain spaces or ')'.
    closing = record.rfind(")")
    if closing < 0:
        raise PermissionError("process identity record is malformed")
    fields = record[closing + 1:].split()
    # The suffix starts at field 3 (state): PPid is field 4 and starttime field 22.
    if len(fields) < 20 or not fields[1].isascii() or not fields[1].isdecimal() or not fields[19].isascii() or not fields[19].isdecimal():
        raise PermissionError("process identity record is incomplete")
    return int(fields[1]), int(fields[19])


class CgroupV2Lease:
    """One child cgroup. Caller must hold the child before exec until attach returns."""

    def __init__(self, parent_fd: int, child_fd: int, name: str):
        self._parent_fd, self._child_fd, self.name = parent_fd, child_fd, name
        self._closed = False
        self._removed = False
        self._terminating = False
        self._lifecycle_lock = threading.RLock()

    @classmethod
    def create(cls, delegated_path: str, workload_id: str,
               limits: CgroupV2Limits | None = None,
               workload_uid: int | None = None,
               workload_gid: int | None = None):
        if not isinstance(workload_id, str) or not _NAME.fullmatch(workload_id):
            raise ValueError("workload_id must be a lowercase safe identifier")
        limits = limits or CgroupV2Limits()
        if (workload_uid is None) != (workload_gid is None):
            raise ValueError("workload UID/GID must be supplied together")
        if workload_uid is not None:
            if (isinstance(workload_uid, bool) or not isinstance(workload_uid, int)
                    or workload_uid <= 0
                    or isinstance(workload_gid, bool) or not isinstance(workload_gid, int)
                    or workload_gid <= 0):
                raise ValueError("workload UID/GID must be positive integers")
        parent = _open_dir(delegated_path)
        try:
            _verify_cgroup2_mount(parent, delegated_path)
            if workload_uid is not None:
                # The parent is the common ancestor needed for migration out of
                # the child. The workload must not have write access to it.
                _assert_workload_cannot_write(
                    parent, "cgroup.procs", workload_uid, workload_gid
                )
            available = set(_read(parent, "cgroup.controllers").split())
            enabled = {v.lstrip("+") for v in _read(parent, "cgroup.subtree_control").split()}
            if not _REQUIRED.issubset(available) or not _REQUIRED.issubset(enabled):
                raise PermissionError("delegated cgroup must expose and enable cpu, memory and pids")
            os.mkdir(workload_id, 0o700, dir_fd=parent)
            child = -1
            try:
                child = os.open(workload_id, os.O_RDONLY | os.O_DIRECTORY |
                                os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent)
                if workload_uid is not None:
                    _assert_workload_cannot_write(
                        child, "cgroup.procs", workload_uid, workload_gid
                    )
                _write(child, "cpu.max", f"{limits.cpu_quota_us} {limits.cpu_period_us}")
                _write(child, "memory.max", str(limits.memory_max_bytes))
                _write(child, "pids.max", str(limits.pids_max))
                # Require recursive cgroup.kill support before any workload starts.
                kill_fd = os.open("cgroup.kill", os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                                  dir_fd=child)
                os.close(kill_fd)
                if _read(child, "cpu.max").split() != [str(limits.cpu_quota_us), str(limits.cpu_period_us)]:
                    raise PermissionError("kernel did not retain cpu.max")
                for file, expected in (("memory.max", str(limits.memory_max_bytes)),
                                       ("pids.max", str(limits.pids_max))):
                    if _read(child, file) != expected:
                        raise PermissionError(f"kernel did not retain {file}")
                return cls(parent, child, workload_id)
            except BaseException as creation_error:
                cleanup_errors: list[BaseException] = []
                if child >= 0:
                    try:
                        os.close(child)
                    except BaseException as exc:
                        cleanup_errors.append(exc)
                try:
                    os.rmdir(workload_id, dir_fd=parent)
                except BaseException as exc:
                    cleanup_errors.append(exc)
                if cleanup_errors:
                    raise BaseExceptionGroup(
                        "cgroup creation failed and rollback was incomplete",
                        [creation_error, *cleanup_errors],
                    )
                raise
        except BaseException as creation_error:
            try:
                os.close(parent)
            except BaseException as close_error:
                raise BaseExceptionGroup(
                    "cgroup creation failed and parent descriptor close failed",
                    [creation_error, close_error],
                )
            raise

    def attach_pre_exec_child(self, pid: int) -> None:
        """Attach a trusted child that is already blocked from exec by its parent."""
        with self._lifecycle_lock:
            if self._closed or self._child_fd < 0:
                raise RuntimeError("cgroup lease is closed")
            if self._terminating:
                raise RuntimeError("cannot attach a process after cgroup termination has begun")
            if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
                raise ValueError("pid must identify a non-init child process")
            pidfd_open = getattr(os, "pidfd_open", None)
            if pidfd_open is None:
                raise PermissionError("kernel/Python runtime does not support pidfd process pinning")
            try:
                pidfd = pidfd_open(pid, 0)
            except OSError as exc:
                raise PermissionError("cannot pin target process identity with pidfd") from exc
            with _managed_fd(pidfd):
                before = _read_process_identity(pid)
                if before[0] != os.getpid():
                    raise PermissionError("cgroup attachment target is not a direct child of the supervisor")
                _write(self._child_fd, "cgroup.procs", str(pid))
                after = _read_process_identity(pid)
                if after != before:
                    raise PermissionError("process identity changed during cgroup attachment")
                if str(pid) not in _read(self._child_fd, "cgroup.procs").split():
                    raise PermissionError("kernel did not confirm cgroup membership")

    def read_usage(self) -> CgroupV2Usage:
        """Read resource counters while the per-agent cgroup still exists."""
        with self._lifecycle_lock:
            if self._closed or self._child_fd < 0:
                raise RuntimeError("cgroup lease is closed")
            cpu_fields: dict[str, int] = {}
            for line in _read(self._child_fd, "cpu.stat").splitlines():
                parts = line.split()
                if (len(parts) != 2 or not parts[0].isascii()
                        or not re.fullmatch(r"[a-z][a-z0-9_]*", parts[0])
                        or not parts[1].isascii() or not parts[1].isdecimal()
                        or parts[0] in cpu_fields):
                    raise PermissionError("cpu.stat contains a malformed or duplicate counter")
                cpu_fields[parts[0]] = int(parts[1])
            if "usage_usec" not in cpu_fields:
                raise PermissionError("cpu.stat has no valid usage_usec counter")
            memory_current = _read_optional_counter(self._child_fd, "memory.current")
            pids_current = _read_optional_counter(self._child_fd, "pids.current")
            if memory_current is None or pids_current is None:
                raise PermissionError("required cgroup memory/pids usage counters are unavailable")
            return CgroupV2Usage(
                cpu_usage_usec=cpu_fields["usage_usec"],
                memory_current_bytes=memory_current,
                memory_peak_bytes=_read_optional_counter(self._child_fd, "memory.peak"),
                pids_current=pids_current,
                pids_peak=_read_optional_counter(self._child_fd, "pids.peak"),
            )

    def terminate_and_wait_empty(self, timeout_seconds: float = 5.0) -> None:
        """Kill every process in this cgroup subtree and wait for populated=0."""
        with self._lifecycle_lock:
            if self._closed or self._child_fd < 0:
                raise RuntimeError("cgroup lease is closed")
            if (isinstance(timeout_seconds, bool)
                    or not isinstance(timeout_seconds, (int, float))
                    or not math.isfinite(timeout_seconds)
                    or timeout_seconds <= 0):
                raise ValueError("timeout_seconds must be positive")
            # Seal the lease before issuing the recursive kill. The same lock
            # serializes attach_pre_exec_child(), preventing a late supervisor
            # attach from repopulating the subtree after populated=0 is observed.
            self._terminating = True
            _write(self._child_fd, "cgroup.kill", "1")
            deadline = time.monotonic() + timeout_seconds
            while True:
                if not _cgroup_is_populated(self._child_fd):
                    return
                if time.monotonic() >= deadline:
                    raise TimeoutError("cgroup subtree did not become empty after cgroup.kill")
                time.sleep(min(0.02, max(0.0, deadline - time.monotonic())))

    def close(self) -> None:
        with self._lifecycle_lock:
            if self._closed:
                return
            if self._child_fd >= 0:
                if _read(self._child_fd, "cgroup.procs").split():
                    raise RuntimeError("cannot remove cgroup while processes remain attached")
                # populated is recursive and also detects processes in descendant cgroups.
                if _cgroup_is_populated(self._child_fd):
                    raise RuntimeError("cannot remove cgroup while its subtree remains populated")
            # Keep descriptors until rmdir succeeds. A transient busy/error condition
            # leaves the lease retryable rather than half-closed.
            if not self._removed:
                os.rmdir(self.name, dir_fd=self._parent_fd)
                self._removed = True
            if self._child_fd >= 0:
                os.close(self._child_fd)
                self._child_fd = -1
            if self._parent_fd >= 0:
                os.close(self._parent_fd)
                self._parent_fd = -1
            self._closed = True

    def __enter__(self):
        with self._lifecycle_lock:
            if self._closed:
                raise RuntimeError("cgroup lease is closed")
            return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
