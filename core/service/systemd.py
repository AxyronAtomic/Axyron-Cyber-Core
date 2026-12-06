"""Render a least-privilege user-scoped systemd unit for the local service."""
from __future__ import annotations

from pathlib import Path
import os
import tempfile
import subprocess
import time
from urllib.error import URLError
from urllib.request import urlopen
import json
import re
import secrets


def _unit_path(value: str) -> str:
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise ValueError("systemd writable paths must be absolute")
    raw = str(path)
    # Prevent systemd token splitting and specifier expansion in filesystem paths.
    return (
        raw.replace("\\", "\\x5c")
        .replace(" ", "\\x20")
        .replace("\t", "\\x09")
        .replace("%", "%%")
    )


def render_systemd_user_unit(
    *,
    exec_start: str,
    working_directory: str | None = None,
    env_file: str | None = None,
    environment: dict[str, str] | None = None,
    read_write_paths: list[str] | tuple[str, ...] = (),
) -> str:
    if (
        not isinstance(exec_start, str)
        or not exec_start.strip()
        or any(ch in exec_start for ch in ("\n", "\r", "\x00"))
    ):
        raise ValueError("exec_start must be a non-empty command without control characters")
    # systemd expands % specifiers in ExecStart; double them so caller-supplied
    # arguments and executable paths are interpreted literally.
    exec_start = exec_start.replace("%", "%%")
    wd = working_directory or "%h"
    if not isinstance(wd, str) or any(ch in wd for ch in ("\n", "\r", "\x00")):
        raise ValueError("working_directory must be a single-line path")
    if wd.startswith("/"):
        wd = _unit_path(wd)
    lines = [
        "[Unit]",
        "Description=Axyron-Core local control service",
        "After=network.target",
        "",
        "[Service]",
        "Type=simple",
        f"WorkingDirectory={wd}",
        f"ExecStart={exec_start}",
        "Restart=on-failure",
        "RestartSec=2",
        "NoNewPrivileges=true",
        "PrivateTmp=true",
        "ProtectSystem=strict",
        "ProtectControlGroups=true",
        "ProtectKernelTunables=true",
        "ProtectKernelModules=true",
        "RestrictSUIDSGID=true",
        "PrivateDevices=true",
        "ProtectHostname=true",
        "LockPersonality=true",
        "RestrictRealtime=true",
        "RestrictNamespaces=true",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "UMask=0077",
    ]
    if read_write_paths:
        unique_paths = sorted({_unit_path(p) for p in read_write_paths})
        lines.append("ReadWritePaths=" + " ".join(unique_paths))
    if env_file:
        if "\n" in env_file or "\r" in env_file:
            raise ValueError("env_file must be a single-line path")
        lines.append(f"EnvironmentFile={_unit_path(env_file)}")
    for key, value in sorted((environment or {}).items()):
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise ValueError("invalid systemd environment variable name")
        if not isinstance(value, str) or any(ch in value for ch in ("\n", "\r", "\x00")):
            raise ValueError("systemd environment values must be strings without control characters")
        escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
        lines.append(f'Environment="{key}={escaped}"')
    lines += [
        "",
        "[Install]",
        "WantedBy=default.target",
        "",
    ]
    return "\n".join(lines)


def _open_directory_chain(path: Path, *, create: bool) -> int:
    """Open an absolute directory without following symlinks in any component."""
    if not path.is_absolute() or any(part in (".", "..") for part in path.parts):
        raise ValueError("systemd unit parent must be a normalized absolute path")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open("/", flags)
    try:
        for component in path.parts[1:]:
            try:
                child_fd = os.open(component, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(component, 0o700, dir_fd=fd)
                except FileExistsError:
                    # Another creator won the race; the no-follow open below
                    # still decides whether the resulting entry is acceptable.
                    pass
                child_fd = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def write_systemd_user_unit(path: str | Path, *, exec_start: str, **kwargs) -> Path:
    """Atomically write a user unit through a no-follow directory descriptor.

    Every ancestor is opened with O_NOFOLLOW; temporary creation, replacement,
    and directory synchronization are descriptor-relative to the verified parent.
    """
    target = Path(path).expanduser()
    if (
        not target.is_absolute()
        or target.name in ("", ".", "..")
        or any(part in (".", "..") for part in target.parts)
        or "/" in target.name
        or "\\x00" in target.name
    ):
        raise ValueError("systemd unit path must be a normalized absolute file path")
    content = render_systemd_user_unit(exec_start=exec_start, **kwargs).encode("utf-8")
    parent_fd = _open_directory_chain(target.parent, create=True)
    temporary_name = f".{target.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    temporary_fd = None
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        temporary_fd = os.open(temporary_name, flags, 0o600, dir_fd=parent_fd)
        with os.fdopen(temporary_fd, "wb") as stream:
            temporary_fd = None
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        # linkat-style publication is atomic and fails if the destination
        # already exists. Unlike os.replace(), it cannot overwrite a unit
        # created after the installer's initial existence check (TOCTOU).
        # Keep this fail-closed: filesystems without hard-link support must
        # not silently fall back to a replacing operation.
        os.link(
            temporary_name,
            target.name,
            src_dir_fd=parent_fd,
            dst_dir_fd=parent_fd,
            follow_symlinks=False,
        )
        os.unlink(temporary_name, dir_fd=parent_fd)
        os.fsync(parent_fd)
    finally:
        if temporary_fd is not None:
            os.close(temporary_fd)
        try:
            os.unlink(temporary_name, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
        os.close(parent_fd)
    return target


def restart_and_check_user_service(
    *,
    unit_name: str = "axyron-core.service",
    port: int = 8765,
    timeout_seconds: float = 30.0,
    expected_version: str | None = None,
) -> dict[str, object]:
    """Restart a user unit and wait for its loopback health endpoint to recover."""
    if (
        not isinstance(unit_name, str)
        or len(unit_name) > 255
        or not re.fullmatch(r"[A-Za-z0-9_@.:-]+\.service", unit_name)
        or unit_name.startswith("-")
    ):
        raise ValueError("unit_name must be a valid systemd service unit name")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not 1 <= timeout_seconds <= 180
    ):
        raise ValueError("timeout_seconds must be between 1 and 180")
    if expected_version is not None and (
        not isinstance(expected_version, str) or not expected_version.strip()
    ):
        raise ValueError("expected_version must be a non-empty string when provided")
    command = ["systemctl", "--user", "restart", unit_name]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=15, check=False)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("systemd restart command timed out") from exc
    if result.returncode:
        raise RuntimeError(
            "systemd restart failed: " + (result.stderr.strip() or result.stdout.strip() or "unknown error")
        )

    deadline = time.monotonic() + float(timeout_seconds)
    last_error = "health endpoint has not responded"
    url = f"http://127.0.0.1:{port}/health"
    while time.monotonic() < deadline:
        try:
            with urlopen(url, timeout=2) as response:
                if response.status != 200:
                    last_error = f"health endpoint returned HTTP {response.status}"
                else:
                    payload = json.loads(response.read())
                    if not isinstance(payload, dict):
                        last_error = "health endpoint returned a non-object payload"
                    elif payload.get("service") != "axyron-core" or payload.get("status") != "ok":
                        last_error = "health endpoint returned an unexpected service status"
                    elif expected_version is not None and payload.get("version") != expected_version:
                        last_error = (
                            f"running version mismatch: expected {expected_version}, "
                            f"received {payload.get('version')}"
                        )
                    else:
                        active = subprocess.run(
                            ["systemctl", "--user", "is-active", "--quiet", unit_name],
                            capture_output=True, text=True, timeout=5, check=False,
                        )
                        if active.returncode == 0:
                            return {
                                "ok": True,
                                "unit": unit_name,
                                "port": port,
                                "version": payload.get("version"),
                                "health": payload,
                            }
                        last_error = "health endpoint responded but systemd unit is not active"
        except (OSError, URLError, TimeoutError, ValueError, subprocess.TimeoutExpired) as exc:
            last_error = str(exc)
        time.sleep(0.5)
    raise RuntimeError(f"service did not become healthy within {timeout_seconds}s: {last_error}")
