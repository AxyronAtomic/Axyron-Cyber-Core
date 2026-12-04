"""Native Windows Service Control Manager host for Axyron-Core.

The SCM owns this process. The HTTP service runs as a child process so the
existing CLI/service composition remains the single application entry point.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import signal
import stat
import subprocess
import sys
import threading
import time
from urllib.error import URLError
from urllib.request import urlopen
from ctypes import wintypes
from pathlib import Path

if os.name != "nt":
    raise RuntimeError("the Axyron-Core Windows service host is available only on Windows")

SERVICE_NAME = "AxyronCore"
SERVICE_WIN32_OWN_PROCESS = 0x00000010
SERVICE_STOPPED = 0x00000001
SERVICE_START_PENDING = 0x00000002
SERVICE_STOP_PENDING = 0x00000003
SERVICE_RUNNING = 0x00000004
SERVICE_ACCEPT_STOP = 0x00000001
SERVICE_ACCEPT_SHUTDOWN = 0x00000004
SERVICE_CONTROL_SHUTDOWN = 0x00000005
SC_MANAGER_CONNECT = 0x0001
SERVICE_CONTROL_STOP = 0x00000001
NO_ERROR = 0
ERROR_CALL_NOT_IMPLEMENTED = 120
CREATE_NEW_PROCESS_GROUP = 0x00000200

class SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
    ]

class SERVICE_TABLE_ENTRYW(ctypes.Structure):
    pass

_HANDLER = ctypes.WINFUNCTYPE(
    wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.LPVOID
)
_SERVICE_MAIN = ctypes.WINFUNCTYPE(None, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR))
SERVICE_TABLE_ENTRYW._fields_ = [("lpServiceName", wintypes.LPWSTR), ("lpServiceProc", _SERVICE_MAIN)]

_kernel = ctypes.WinDLL("Advapi32", use_last_error=True)
_kernel.RegisterServiceCtrlHandlerExW.argtypes = [wintypes.LPCWSTR, _HANDLER, wintypes.LPVOID]
_kernel.RegisterServiceCtrlHandlerExW.restype = wintypes.HANDLE
_kernel.SetServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(SERVICE_STATUS)]
_kernel.SetServiceStatus.restype = wintypes.BOOL
_kernel.StartServiceCtrlDispatcherW.argtypes = [ctypes.POINTER(SERVICE_TABLE_ENTRYW)]
_kernel.StartServiceCtrlDispatcherW.restype = wintypes.BOOL
_status_handle = None
_status = SERVICE_STATUS()
_stop_requested = threading.Event()
_child: subprocess.Popen | None = None
_config_path: str | None = None
_handler_callback = None
_service_main_callback = None

def _report(state: int, win32_exit: int = NO_ERROR, wait_hint: int = 0) -> None:
    global _status
    _status.dwServiceType = SERVICE_WIN32_OWN_PROCESS
    _status.dwCurrentState = state
    _status.dwControlsAccepted = (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN) if state == SERVICE_RUNNING else 0
    _status.dwWin32ExitCode = win32_exit
    _status.dwServiceSpecificExitCode = 0
    _status.dwCheckPoint = 1 if state in (SERVICE_START_PENDING, SERVICE_STOP_PENDING) else 0
    _status.dwWaitHint = wait_hint
    if _status_handle:
        _kernel.SetServiceStatus(_status_handle, ctypes.byref(_status))

def _control_handler(control, event_type, event_data, context):
    if control in (SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN):
        _report(SERVICE_STOP_PENDING, wait_hint=20_000)
        _stop_requested.set()
        return NO_ERROR
    return ERROR_CALL_NOT_IMPLEMENTED

def _read_service_config(path: Path) -> dict:
    """Read service.json through one Windows handle, rejecting visible reparse parents.

    The final object is opened with FILE_FLAG_OPEN_REPARSE_POINT and validated
    through its descriptor, avoiding the previous stat-then-read path race.
    Parent components are still inspected by pathname; a concurrent parent
    replacement remains a documented Windows limitation.
    """
    import msvcrt

    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:-1]:
        current = current / part
        info = current.lstat()
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISDIR(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & 0x0400
        ):
            raise RuntimeError("service config parent must be a real directory, not a reparse point")

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE
    handle = create_file(
        str(absolute), 0x80000000, 0x00000001 | 0x00000002 | 0x00000004,
        None, 3, 0x00200000, None,
    )
    if handle == wintypes.HANDLE(-1).value:
        error = ctypes.get_last_error()
        raise OSError(error, "CreateFileW could not open service config safely", str(absolute))

    fd = None
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY)
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & 0x0400
            or info.st_size > 64 * 1024
        ):
            raise RuntimeError("service config must be a regular, non-reparse file no larger than 64 KiB")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            payload = stream.read(64 * 1024 + 1)
        if len(payload) > 64 * 1024:
            raise RuntimeError("service config exceeds 64 KiB")
    finally:
        if fd is not None:
            os.close(fd)
        else:
            kernel32.CloseHandle(handle)

    data = json.loads(payload.decode("utf-8"))
    if not isinstance(data, dict):
        raise RuntimeError("service config must contain a JSON object")
    return data


def _run_service(argc, argv) -> None:
    global _status_handle, _child
    _status_handle = _kernel.RegisterServiceCtrlHandlerExW(
        SERVICE_NAME, _handler_callback, None
    )
    if not _status_handle:
        return
    _report(SERVICE_START_PENDING, wait_hint=15_000)
    try:
        if not _config_path:
            raise RuntimeError("service config path is required")
        config = Path(_config_path)
        if not config.is_absolute():
            raise RuntimeError("service config must be an absolute file path")
        config_data = _read_service_config(config)
        if not isinstance(config_data, dict):
            raise RuntimeError("service config must contain a JSON object")
        if config_data.get("host") != "127.0.0.1":
            raise RuntimeError("Windows service API must remain bound to loopback")
        if config_data.get("license_required") is not True:
            raise RuntimeError("Windows service must require an active license")
        for key in (
            "license_public_keys_path",
            "integrity_manifest_path",
            "integrity_public_key_path",
            "integrity_installation_root",
        ):
            value = config_data.get(key)
            if not isinstance(value, str) or not value or not Path(value).is_absolute():
                raise RuntimeError(f"service config is missing a valid absolute {key}")
        port = config_data.get("port", 8765)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise RuntimeError("service config contains an invalid loopback port")
        command = [
            sys.executable, "-m", "core.cli", "serve",
            "--config", str(config),
            "--require-license",
        ]
        _child = subprocess.Popen(
            command,
            creationflags=CREATE_NEW_PROCESS_GROUP,
            env={
                **os.environ,
                "PYTHONDONTWRITEBYTECODE": "1",
                "AXYRON_CORE_STATE_DIR": str(config.parent.parent / "state"),
            },
        )
        health_url = f"http://127.0.0.1:{port}/health"
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not _stop_requested.is_set():
            if _child.poll() is not None:
                raise RuntimeError("Axyron-Core service process exited during startup")
            try:
                with urlopen(health_url, timeout=1) as response:
                    if response.status == 200:
                        break
            except (OSError, URLError, TimeoutError):
                pass
            time.sleep(0.25)
        else:
            raise RuntimeError("Axyron-Core health endpoint did not become ready within 30 seconds")
        _report(SERVICE_RUNNING)
        while not _stop_requested.wait(0.5):
            code = _child.poll()
            if code is not None:
                _report(SERVICE_STOPPED, win32_exit=code or 1)
                return
        if _child.poll() is None:
            try:
                _child.send_signal(signal.CTRL_BREAK_EVENT)
                _child.wait(timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                _child.terminate()
                try:
                    _child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    _child.kill()
                    _child.wait()
        _report(SERVICE_STOPPED)
    except Exception:
        if _child is not None and _child.poll() is None:
            _child.kill()
            _child.wait()
        _report(SERVICE_STOPPED, win32_exit=1)

def main() -> int:
    global _config_path, _handler_callback, _service_main_callback
    parser = argparse.ArgumentParser(prog="axyron-core-windows-service")
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    _config_path = str(Path(args.config).expanduser())
    _handler_callback = _HANDLER(_control_handler)
    _service_main_callback = _SERVICE_MAIN(_run_service)
    table = (SERVICE_TABLE_ENTRYW * 2)()
    table[0].lpServiceName = SERVICE_NAME
    table[0].lpServiceProc = _service_main_callback
    table[1].lpServiceName = None
    table[1].lpServiceProc = _SERVICE_MAIN()
    if not _kernel.StartServiceCtrlDispatcherW(table):
        error = ctypes.get_last_error()
        raise OSError(error, "StartServiceCtrlDispatcherW failed")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
