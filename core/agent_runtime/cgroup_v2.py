"""Fail-closed cgroup v2 leases for an administrator-delegated subtree."""
from __future__ import annotations
import os
import re
import stat
from dataclasses import dataclass
from pathlib import PurePosixPath

_REQUIRED = frozenset({"cpu", "memory", "pids"})
_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")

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

def _open_dir(path: str) -> int:
    p = PurePosixPath(path)
    if not p.is_absolute() or ".." in p.parts:
        raise ValueError("delegated cgroup path must be absolute and traversal-free")
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
    fd = os.open("/", flags)
    try:
        for part in p.parts[1:]:
            if part in ("", "."): continue
            nxt = os.open(part, flags | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except Exception:
        os.close(fd)
        raise

def _read(fd: int, name: str) -> str:
    handle = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=fd)
    try:
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise PermissionError(f"{name} is not a regular cgroup control")
        data = bytearray()
        while True:
            chunk = os.read(handle, 4096)
            if not chunk: break
            data.extend(chunk)
            if len(data) > 65536: raise ValueError("cgroup control exceeds read limit")
        return data.decode("ascii").strip()
    finally: os.close(handle)

def _write(fd: int, name: str, value: str) -> None:
    handle = os.open(name, os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=fd)
    try:
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise PermissionError(f"{name} is not a regular cgroup control")
        payload = value.encode("ascii")
        if os.write(handle, payload) != len(payload):
            raise OSError(f"short write to {name}")
    finally: os.close(handle)

class CgroupV2Lease:
    """One child cgroup. Attach only a trusted process held before exec."""
    def __init__(self, parent_fd: int, child_fd: int, name: str):
        self._parent_fd, self._child_fd, self.name = parent_fd, child_fd, name
        self._closed = False

    @classmethod
    def create(cls, delegated_path: str, workload_id: str,
               limits: CgroupV2Limits | None = None):
        if not isinstance(workload_id, str) or not _NAME.fullmatch(workload_id):
            raise ValueError("workload_id must be a lowercase safe identifier")
        limits = limits or CgroupV2Limits()
        parent = _open_dir(delegated_path)
        try:
            available = set(_read(parent, "cgroup.controllers").split())
            enabled = {v.lstrip("+") for v in _read(parent, "cgroup.subtree_control").split()}
            if not _REQUIRED.issubset(available) or not _REQUIRED.issubset(enabled):
                raise PermissionError("delegated cgroup must expose and enable cpu, memory and pids")
            os.mkdir(workload_id, 0o700, dir_fd=parent)
            child = -1
            try:
                child = os.open(workload_id, os.O_RDONLY | os.O_DIRECTORY |
                                os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent)
                _write(child, "cpu.max", f"{limits.cpu_quota_us} {limits.cpu_period_us}")
                _write(child, "memory.max", str(limits.memory_max_bytes))
                _write(child, "pids.max", str(limits.pids_max))
                if _read(child, "cpu.max").split() != [str(limits.cpu_quota_us), str(limits.cpu_period_us)]:
                    raise PermissionError("kernel did not retain cpu.max")
                for file, expected in (("memory.max", str(limits.memory_max_bytes)),
                                       ("pids.max", str(limits.pids_max))):
                    if _read(child, file) != expected:
                        raise PermissionError(f"kernel did not retain {file}")
                return cls(parent, child, workload_id)
            except Exception:
                if child >= 0: os.close(child)
                try: os.rmdir(workload_id, dir_fd=parent)
                except OSError: pass
                raise
        except Exception:
            os.close(parent)
            raise

    def attach_blocked_child(self, pid: int) -> None:
        if self._closed: raise RuntimeError("cgroup lease is closed")
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
            raise ValueError("pid must identify a non-init child process")
        _write(self._child_fd, "cgroup.procs", str(pid))
        if str(pid) not in _read(self._child_fd, "cgroup.procs").split():
            raise PermissionError("kernel did not confirm cgroup membership")

    def close(self) -> None:
        if self._closed: return
        if _read(self._child_fd, "cgroup.procs").split():
            raise RuntimeError("cannot remove cgroup while processes remain attached")
        os.close(self._child_fd)
        self._child_fd = -1
        os.rmdir(self.name, dir_fd=self._parent_fd)
        os.close(self._parent_fd)
        self._parent_fd = -1
        self._closed = True

    def __enter__(self):
        if self._closed: raise RuntimeError("cgroup lease is closed")
        return self
    def __exit__(self, exc_type, exc, tb):
        self.close()
