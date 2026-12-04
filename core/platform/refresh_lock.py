"""Cross-process serialization for installation-bound OAuth refresh rotation.

Linux only for now. The lock lives in the user's private systemd runtime
directory and is opened relative to verified directory descriptors.
"""
from __future__ import annotations

import asyncio
import math
import sys

try:
    import fcntl
except ImportError:  # Windows imports remain usable; locking fails closed there for now.
    fcntl = None
import os
import stat
from pathlib import Path
from uuid import UUID


class InstallationRefreshLockError(RuntimeError):
    """The per-installation inter-process lock cannot be established safely."""


class InstallationRefreshLock:
    """Async context manager backed by an advisory Linux flock."""

    def __init__(self, installation_id: str, *, wait_seconds: float = 30.0) -> None:
        try:
            self._installation_id = str(UUID(installation_id))
        except (TypeError, ValueError, AttributeError):
            raise ValueError("installation_id must be a UUID") from None
        if (isinstance(wait_seconds, bool) or not isinstance(wait_seconds, (int, float))
                or not math.isfinite(wait_seconds) or wait_seconds <= 0):
            raise ValueError("wait_seconds must be positive")
        self._wait_seconds = float(wait_seconds)
        self._fd: int | None = None

    @staticmethod
    def _open_lock_file(installation_id: str) -> int:
        if not sys.platform.startswith("linux") or fcntl is None:
            raise InstallationRefreshLockError(
                "cross-process refresh locking is currently supported only on Linux"
            )
        runtime = os.environ.get("XDG_RUNTIME_DIR")
        if not runtime:
            raise InstallationRefreshLockError(
                "XDG_RUNTIME_DIR is required for safe cross-process refresh locking"
            )
        runtime_path = Path(runtime)
        if not runtime_path.is_absolute() or any(part in (".", "..") for part in runtime_path.parts):
            raise InstallationRefreshLockError("XDG_RUNTIME_DIR is not a normalized absolute path")

        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        runtime_fd = None
        lock_dir_fd = None
        try:
            runtime_fd = os.open(str(runtime_path), flags)
            runtime_info = os.fstat(runtime_fd)
            if (not stat.S_ISDIR(runtime_info.st_mode)
                    or runtime_info.st_uid != os.getuid()
                    or stat.S_IMODE(runtime_info.st_mode) & 0o077):
                raise InstallationRefreshLockError("XDG_RUNTIME_DIR ownership or permissions are unsafe")

            try:
                os.mkdir("axyron-core", 0o700, dir_fd=runtime_fd)
            except FileExistsError:
                pass
            lock_dir_fd = os.open("axyron-core", flags, dir_fd=runtime_fd)
            lock_dir_info = os.fstat(lock_dir_fd)
            if (not stat.S_ISDIR(lock_dir_info.st_mode)
                    or lock_dir_info.st_uid != os.getuid()
                    or stat.S_IMODE(lock_dir_info.st_mode) & 0o077):
                raise InstallationRefreshLockError("refresh lock directory ownership or permissions are unsafe")

            name = f"refresh-{installation_id}.lock"
            file_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            fd = os.open(name, file_flags, 0o600, dir_fd=lock_dir_fd)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) & 0o077):
                os.close(fd)
                raise InstallationRefreshLockError("refresh lock file ownership or permissions are unsafe")
            return fd
        except InstallationRefreshLockError:
            raise
        except OSError:
            raise InstallationRefreshLockError("could not safely open the per-installation refresh lock") from None
        finally:
            if lock_dir_fd is not None:
                os.close(lock_dir_fd)
            if runtime_fd is not None:
                os.close(runtime_fd)

    async def __aenter__(self) -> "InstallationRefreshLock":
        fd = self._open_lock_file(self._installation_id)
        deadline = asyncio.get_running_loop().time() + self._wait_seconds
        try:
            while True:
                try:
                    await asyncio.to_thread(fcntl.flock, fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self._fd = fd
                    return self
                except BlockingIOError:
                    if asyncio.get_running_loop().time() >= deadline:
                        raise InstallationRefreshLockError("timed out waiting for the installation refresh lock")
                    await asyncio.sleep(0.05)
        except BaseException:
            os.close(fd)
            raise

    async def __aexit__(self, exc_type, exc, traceback) -> None:
        fd, self._fd = self._fd, None
        if fd is not None:
            try:
                await asyncio.to_thread(fcntl.flock, fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

