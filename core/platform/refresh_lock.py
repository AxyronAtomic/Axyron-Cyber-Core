"""Cross-process serialization for installation-bound OAuth refresh rotation.

Linux uses advisory flock in the private systemd runtime directory. Windows
uses LockFileEx in a per-user LocalAppData directory. Other platforms fail
closed until a platform-specific lock with equivalent guarantees is available.
"""
from __future__ import annotations

import asyncio
import ctypes
import math
import os
import stat
import sys
from pathlib import Path
from uuid import UUID

try:
    import fcntl
except ImportError:  # Windows imports remain usable.
    fcntl = None

if os.name == "nt":
    from ctypes import wintypes

    class _Overlapped(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    class _ByHandleFileInformation(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", wintypes.FILETIME),
            ("ftLastAccessTime", wintypes.FILETIME),
            ("ftLastWriteTime", wintypes.FILETIME),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]
else:
    _Overlapped = None
    _ByHandleFileInformation = None


class InstallationRefreshLockError(RuntimeError):
    """The per-installation inter-process lock cannot be established safely."""


class InstallationRefreshLock:
    """Async context manager backed by an OS-level per-installation lock."""

    _WINDOWS_ERROR_LOCK_VIOLATION = 33
    _WINDOWS_FILE_ATTRIBUTE_DIRECTORY = 0x10
    _WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
    _WINDOWS_GENERIC_READ = 0x80000000
    _WINDOWS_GENERIC_WRITE = 0x40000000
    _WINDOWS_FILE_READ_ATTRIBUTES = 0x80
    _WINDOWS_FILE_SHARE_READ = 0x1
    _WINDOWS_FILE_SHARE_WRITE = 0x2
    _WINDOWS_OPEN_EXISTING = 3
    _WINDOWS_OPEN_ALWAYS = 4
    _WINDOWS_FILE_ATTRIBUTE_NORMAL = 0x80
    _WINDOWS_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    _WINDOWS_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    _WINDOWS_LOCKFILE_EXCLUSIVE_LOCK = 0x2
    _WINDOWS_LOCKFILE_FAIL_IMMEDIATELY = 0x1
    _WINDOWS_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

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
        self._win_handle = None
        self._win_overlapped = None
        self._win_kernel32 = None

    @staticmethod
    def _open_lock_file_linux(installation_id: str) -> int:
        if not sys.platform.startswith("linux") or fcntl is None:
            raise InstallationRefreshLockError("Linux flock is unavailable")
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

    @classmethod
    def _windows_kernel32(cls):
        if os.name != "nt":
            raise InstallationRefreshLockError("Windows locking is unavailable on this platform")
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.GetFileInformationByHandle.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(_ByHandleFileInformation),
        ]
        kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
        kernel32.LockFileEx.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
            wintypes.DWORD, ctypes.POINTER(_Overlapped),
        ]
        kernel32.LockFileEx.restype = wintypes.BOOL
        kernel32.UnlockFileEx.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
            ctypes.POINTER(_Overlapped),
        ]
        kernel32.UnlockFileEx.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        return kernel32

    @classmethod
    def _open_windows_path(cls, kernel32, path: Path, *, directory: bool):
        flags = cls._WINDOWS_FILE_FLAG_OPEN_REPARSE_POINT
        if directory:
            flags |= cls._WINDOWS_FILE_FLAG_BACKUP_SEMANTICS
        handle = kernel32.CreateFileW(
            str(path),
            cls._WINDOWS_FILE_READ_ATTRIBUTES if directory else cls._WINDOWS_GENERIC_READ | cls._WINDOWS_GENERIC_WRITE,
            cls._WINDOWS_FILE_SHARE_READ | cls._WINDOWS_FILE_SHARE_WRITE,
            None,
            cls._WINDOWS_OPEN_EXISTING if directory else cls._WINDOWS_OPEN_ALWAYS,
            flags | cls._WINDOWS_FILE_ATTRIBUTE_NORMAL,
            None,
        )
        if handle == cls._WINDOWS_INVALID_HANDLE_VALUE:
            raise InstallationRefreshLockError("could not open the Windows refresh-lock path safely")
        info = _ByHandleFileInformation()
        if not kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            kernel32.CloseHandle(handle)
            raise InstallationRefreshLockError("could not inspect the Windows refresh-lock path")
        attrs = info.dwFileAttributes
        if directory:
            valid = bool(attrs & cls._WINDOWS_FILE_ATTRIBUTE_DIRECTORY)
        else:
            valid = not bool(attrs & cls._WINDOWS_FILE_ATTRIBUTE_DIRECTORY)
        if not valid or attrs & cls._WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT:
            kernel32.CloseHandle(handle)
            raise InstallationRefreshLockError("Windows refresh-lock path is not a safe regular file or directory")
        return handle

    @staticmethod
    def _try_windows_lock(kernel32, handle, overlapped):
        acquired = kernel32.LockFileEx(
            handle,
            InstallationRefreshLock._WINDOWS_LOCKFILE_EXCLUSIVE_LOCK
            | InstallationRefreshLock._WINDOWS_LOCKFILE_FAIL_IMMEDIATELY,
            0, 1, 0, ctypes.byref(overlapped),
        )
        return bool(acquired), 0 if acquired else ctypes.get_last_error()

    @classmethod
    def _open_lock_file_windows(cls, installation_id: str):
        kernel32 = cls._windows_kernel32()
        local_app_data = os.environ.get("LOCALAPPDATA")
        if not local_app_data:
            raise InstallationRefreshLockError("LOCALAPPDATA is required for Windows refresh locking")
        root = Path(local_app_data)
        if not root.is_absolute():
            raise InstallationRefreshLockError("LOCALAPPDATA must be an absolute path")
        root_handle = cls._open_windows_path(kernel32, root, directory=True)
        kernel32.CloseHandle(root_handle)

        app_dir = root / "Axyron-Core"
        lock_dir = app_dir / "locks"
        try:
            os.makedirs(lock_dir, exist_ok=True)
        except OSError:
            raise InstallationRefreshLockError("could not create the per-user Windows refresh-lock directory") from None
        app_handle = cls._open_windows_path(kernel32, app_dir, directory=True)
        kernel32.CloseHandle(app_handle)
        directory_handle = cls._open_windows_path(kernel32, lock_dir, directory=True)
        kernel32.CloseHandle(directory_handle)

        lock_path = lock_dir / f"refresh-{installation_id}.lock"
        handle = cls._open_windows_path(kernel32, lock_path, directory=False)
        return kernel32, handle

    async def __aenter__(self) -> "InstallationRefreshLock":
        deadline = asyncio.get_running_loop().time() + self._wait_seconds
        if sys.platform.startswith("linux"):
            fd = self._open_lock_file_linux(self._installation_id)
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

        if os.name == "nt":
            kernel32, handle = self._open_lock_file_windows(self._installation_id)
            try:
                while True:
                    overlapped = _Overlapped()
                    acquired, error = await asyncio.to_thread(
                        self._try_windows_lock, kernel32, handle, overlapped
                    )
                    if acquired:
                        self._win_kernel32 = kernel32
                        self._win_handle = handle
                        self._win_overlapped = overlapped
                        return self
                    if error != self._WINDOWS_ERROR_LOCK_VIOLATION:
                        raise InstallationRefreshLockError("Windows could not acquire the installation refresh lock")
                    if asyncio.get_running_loop().time() >= deadline:
                        raise InstallationRefreshLockError("timed out waiting for the installation refresh lock")
                    await asyncio.sleep(0.05)
            except BaseException:
                kernel32.CloseHandle(handle)
                raise

        raise InstallationRefreshLockError(
            "cross-process refresh locking is supported only on Linux and Windows"
        )

    async def __aexit__(self, exc_type, exc, traceback) -> None:
        fd, self._fd = self._fd, None
        if fd is not None:
            try:
                await asyncio.to_thread(fcntl.flock, fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
            return

        handle, self._win_handle = self._win_handle, None
        kernel32, self._win_kernel32 = self._win_kernel32, None
        overlapped, self._win_overlapped = self._win_overlapped, None
        if handle is not None and kernel32 is not None and overlapped is not None:
            try:
                unlocked = await asyncio.to_thread(
                    kernel32.UnlockFileEx, handle, 0, 1, 0, ctypes.byref(overlapped)
                )
                if not unlocked:
                    raise InstallationRefreshLockError("Windows could not release the installation refresh lock")
            finally:
                kernel32.CloseHandle(handle)
