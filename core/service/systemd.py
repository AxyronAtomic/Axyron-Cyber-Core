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


def write_systemd_user_unit(path: str | Path, *, exec_start: str, **kwargs) -> Path:
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    content = render_systemd_user_unit(exec_start=exec_start, **kwargs)
    fd, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
    finally:
        Path(temporary).unlink(missing_ok=True)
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
