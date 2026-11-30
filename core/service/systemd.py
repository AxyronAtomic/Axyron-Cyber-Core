"""Render a least-privilege user-scoped systemd unit for the local service."""
from __future__ import annotations

from pathlib import Path
import os
import tempfile


def _unit_path(value: str) -> str:
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise ValueError("systemd writable paths must be absolute")
    raw = str(path)
    # systemd unit-file path escaping for whitespace and backslashes.
    return raw.replace("\\", "\\x5c").replace(" ", "\\x20").replace("\t", "\\x09")


def render_systemd_user_unit(
    *,
    exec_start: str,
    working_directory: str | None = None,
    env_file: str | None = None,
    environment: dict[str, str] | None = None,
    read_write_paths: list[str] | tuple[str, ...] = (),
) -> str:
    if not isinstance(exec_start, str) or not exec_start.strip() or "\n" in exec_start:
        raise ValueError("exec_start must be a non-empty single-line command")
    wd = working_directory or "%h"
    if "\n" in wd:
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
    ]
    if read_write_paths:
        unique_paths = sorted({_unit_path(p) for p in read_write_paths})
        lines.append("ReadWritePaths=" + " ".join(unique_paths))
    if env_file:
        if "\n" in env_file:
            raise ValueError("env_file must be a single-line path")
        lines.append(f"EnvironmentFile={env_file}")
    for key, value in sorted((environment or {}).items()):
        if not key.replace("_", "").isalnum() or not key[0].isalpha():
            raise ValueError("invalid systemd environment variable name")
        if "\n" in value or "\r" in value:
            raise ValueError("systemd environment values must be single-line")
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
