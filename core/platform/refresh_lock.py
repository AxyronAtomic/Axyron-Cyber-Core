"""Cross-process serialization for installation-bound OAuth refresh rotation.

Linux uses a private runtime-directory flock. Windows uses a global named
mutex whose default DACL is inherited from the creating process token, so
processes running as the same service identity serialize across sessions.
"""
from __future__ import annotations

import asyncio
import ctypes
import math
import sys
from concurrent.futures import ThreadPoolExecutor

try:
    import fcntl
except ImportError:  # Windows imports remain usable.
    fcntl = None
import os
import stat
from pathlib import Path
from uuid import UUID


class InstallationRefreshLockError(RuntimeError):
    """The per-installation inter-process lock cannot be established safely."""


class InstallationRefreshLock:
    """Async context manager backed by an OS-level inter-process lock."""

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
        self._windows_kernel32 = None
        self._windows_handle = None
        self._windows_executor: ThreadPoolExecutor | None = None

    @staticmethod
    def _open_lock_file(installation_id: str) -> int:
        if not sys.platform.startswith("linux") or fcntl is None:
            raise InstallationRefreshLockError(
                "file-based refresh locking is supported only on Linux"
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

    @staticmethod
    def _open_macos_lock_file(installation_id: str) -> int:
        if sys.platform != "darwin" or fcntl is None:
            raise InstallationRefreshLockError("macOS flock is unavailable")
        home = Path.home()
        if not home.is_absolute():
            raise InstallationRefreshLockError("the macOS home directory is not absolute")

        directory_flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        home_fd = None
        current_fd = None
        try:
            home_fd = os.open(str(home), directory_flags)
            home_info = os.fstat(home_fd)
            uid = os.getuid()
            if (
                not stat.S_ISDIR(home_info.st_mode)
                or home_info.st_uid != uid
                or stat.S_IMODE(home_info.st_mode) & 0o022
            ):
                raise InstallationRefreshLockError("macOS home directory ownership or permissions are unsafe")

            current_fd = home_fd
            home_fd = None
            for name, private in (
                ("Library", False),
                ("Caches", False),
                ("Axyron-Core", True),
                ("locks", True),
            ):
                try:
                    os.mkdir(name, 0o700, dir_fd=current_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(name, directory_flags, dir_fd=current_fd)
                info = os.fstat(next_fd)
                mode = stat.S_IMODE(info.st_mode)
                unsafe_mode = bool(mode & 0o077) if private else bool(mode & 0o022)
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or unsafe_mode:
                    os.close(next_fd)
                    raise InstallationRefreshLockError(
                        f"macOS refresh-lock directory {name!r} has unsafe ownership or permissions"
                    )
                os.close(current_fd)
                current_fd = next_fd

            lock_name = f"refresh-{installation_id}.lock"
            file_flags = (
                os.O_RDWR
                | os.O_CREAT
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            fd = os.open(lock_name, file_flags, 0o600, dir_fd=current_fd)
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != uid
                or stat.S_IMODE(info.st_mode) & 0o077
                or info.st_nlink != 1
            ):
                os.close(fd)
                raise InstallationRefreshLockError("macOS refresh lock file ownership or permissions are unsafe")
            return fd
        except InstallationRefreshLockError:
            raise
        except OSError:
            raise InstallationRefreshLockError("could not safely open the macOS per-installation refresh lock") from None
        finally:
            if current_fd is not None:
                os.close(current_fd)
            if home_fd is not None:
                os.close(home_fd)

    @staticmethod
    def _create_windows_mutex(installation_id: str):
        if sys.platform != "win32":
            raise InstallationRefreshLockError("Windows mutex locking is unavailable on this platform")
        import ctypes
        from ctypes import wintypes

        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
            kernel32.CreateMutexW.restype = wintypes.HANDLE
            kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            kernel32.WaitForSingleObject.restype = wintypes.DWORD
            kernel32.ReleaseMutex.argtypes = [wintypes.HANDLE]
            kernel32.ReleaseMutex.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            # NULL security attributes select the process token's default DACL.
            # Global scope coordinates service processes across Windows sessions.
            name = f"Global\\AxyronCoreRefresh-{installation_id}"
            handle = kernel32.CreateMutexW(None, False, name)
            if not handle:
                raise InstallationRefreshLockError("could not create the protected Windows refresh mutex")
            return kernel32, handle
        except InstallationRefreshLockError:
            raise
        except Exception:
            raise InstallationRefreshLockError("Windows refresh mutex initialization failed") from None

    async def _enter_windows(self) -> "InstallationRefreshLock":
        executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="axyron-refresh-lock")
        handle = None
        kernel32 = None
        wait_future = None
        loop = asyncio.get_running_loop()
        try:
            kernel32, handle = self._create_windows_mutex(self._installation_id)
            timeout_ms = min(0xFFFFFFFE, max(1, math.ceil(self._wait_seconds * 1000)))
            # A mutex is owned by a thread, not merely by a process. Keep both
            # WaitForSingleObject and ReleaseMutex on this dedicated worker.
            def wait_for_mutex():
                result = kernel32.WaitForSingleObject(handle, timeout_ms)
                error = ctypes.get_last_error() if result == 0xFFFFFFFF else 0
                return result, error

            wait_future = loop.run_in_executor(executor, wait_for_mutex)
            result, error = await asyncio.shield(wait_future)
            if result in (0x00000000, 0x00000080):  # WAIT_OBJECT_0 / WAIT_ABANDONED
                self._windows_kernel32 = kernel32
                self._windows_handle = handle
                self._windows_executor = executor
                return self
            if result == 0x00000102:  # WAIT_TIMEOUT
                raise InstallationRefreshLockError("timed out waiting for the Windows installation refresh mutex")
            raise InstallationRefreshLockError(
                f"Windows installation refresh mutex wait failed (winerror={error})"
            )
        except BaseException:
            # If the coroutine is cancelled while the worker is waiting, let
            # that same worker finish and release ownership before closing.
            if wait_future is not None:
                try:
                    result, _ = await asyncio.shield(wait_future)
                    if result in (0x00000000, 0x00000080) and kernel32 is not None and handle:
                        await loop.run_in_executor(executor, kernel32.ReleaseMutex, handle)
                except BaseException:
                    pass
            if kernel32 is not None and handle:
                try:
                    await loop.run_in_executor(executor, kernel32.CloseHandle, handle)
                except BaseException:
                    pass
            executor.shutdown(wait=True)
            raise

    async def __aenter__(self) -> "InstallationRefreshLock":
        if sys.platform == "win32":
            return await self._enter_windows()
        if sys.platform.startswith("linux"):
            fd = self._open_lock_file(self._installation_id)
        elif sys.platform == "darwin":
            fd = self._open_macos_lock_file(self._installation_id)
        else:
            raise InstallationRefreshLockError(
                "cross-process refresh locking is currently supported only on Linux, macOS and Windows"
            )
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
        if self._windows_handle is not None:
            handle = self._windows_handle
            kernel32 = self._windows_kernel32
            executor = self._windows_executor
            self._windows_handle = None
            self._windows_kernel32 = None
            self._windows_executor = None
            if executor is not None and kernel32 is not None:
                loop = asyncio.get_running_loop()
                try:
                    released = await loop.run_in_executor(executor, kernel32.ReleaseMutex, handle)
                    if not released:
                        raise InstallationRefreshLockError("Windows refresh mutex release failed")
                finally:
                    try:
                        await loop.run_in_executor(executor, kernel32.CloseHandle, handle)
                    finally:
                        executor.shutdown(wait=True)
            return

        fd, self._fd = self._fd, None
        if fd is not None:
            try:
                await asyncio.to_thread(fcntl.flock, fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
