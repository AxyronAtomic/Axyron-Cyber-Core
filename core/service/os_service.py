"""OS service lifecycle helpers: launchd (macOS) and Windows service command."""
from __future__ import annotations

from pathlib import Path, PureWindowsPath
import plistlib
import re
import subprocess


def _validate_plist_text(value: str, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be a non-empty string")
    # XML 1.0 cannot represent NUL, most C0 controls, or surrogate code points.
    for char in value:
        codepoint = ord(char)
        if not (
            codepoint in (0x9, 0xA, 0xD)
            or 0x20 <= codepoint <= 0xD7FF
            or 0xE000 <= codepoint <= 0xFFFD
            or 0x10000 <= codepoint <= 0x10FFFF
        ):
            raise ValueError(f"{field} contains a character forbidden by XML 1.0")
    return value


def render_launchd_plist(*, label: str, program_arguments: list[str], working_directory: str, stdout_path: str, stderr_path: str) -> str:
    """Render a launchd plist with a standards-compliant XML serializer."""
    _validate_plist_text(label, "label")
    if not re.fullmatch(r"[A-Za-z0-9.-]+", label):
        raise ValueError("label must contain only letters, digits, dots, and hyphens")
    if not isinstance(program_arguments, list) or not program_arguments:
        raise ValueError("program_arguments must be a non-empty list")
    arguments = [
        _validate_plist_text(argument, f"program_arguments[{index}]")
        for index, argument in enumerate(program_arguments)
    ]
    if not Path(arguments[0]).is_absolute():
        raise ValueError("the launchd executable path must be absolute")
    paths = {}
    for field, value in (
        ("working_directory", working_directory),
        ("stdout_path", stdout_path),
        ("stderr_path", stderr_path),
    ):
        checked = _validate_plist_text(value, field)
        if not Path(checked).is_absolute():
            raise ValueError(f"{field} must be an absolute path")
        paths[field] = checked

    payload = {
        "Label": label,
        "ProgramArguments": arguments,
        "WorkingDirectory": paths["working_directory"],
        "RunAtLoad": True,
        "KeepAlive": True,
        "StandardOutPath": paths["stdout_path"],
        "StandardErrorPath": paths["stderr_path"],
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True).decode("utf-8")


def render_windows_service_commands(*, service_name: str, bin_path: str) -> dict[str, str]:
    """Render safe sc.exe commands for a native Windows service."""
    if not isinstance(service_name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", service_name):
        raise ValueError("service_name contains unsupported characters")
    if (
        not isinstance(bin_path, str)
        or not bin_path
        or any(ord(char) < 0x20 for char in bin_path)
        or not PureWindowsPath(bin_path).is_absolute()
    ):
        raise ValueError("bin_path must be an absolute Windows executable path without control characters")
    # subprocess.list2cmdline applies Windows command-line quoting, unlike
    # shlex.quote (which follows POSIX shell rules and is incorrect for sc.exe).
    qbin = subprocess.list2cmdline([bin_path])
    return {
        "install": f"sc.exe create {service_name} binPath= {qbin} start= auto",
        "start": f"sc.exe start {service_name}",
        "stop": f"sc.exe stop {service_name}",
        "delete": f"sc.exe delete {service_name}",
    }
