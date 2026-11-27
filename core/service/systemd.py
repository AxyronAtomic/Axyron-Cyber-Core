"""Render a user-scoped systemd unit for the loopback-only local service."""
from __future__ import annotations

from pathlib import Path


def render_systemd_user_unit(
    *,
    exec_start: str,
    working_directory: str | None = None,
    env_file: str | None = None,
) -> str:
    if not isinstance(exec_start, str) or not exec_start.strip():
        raise ValueError("exec_start must be a non-empty string")
    wd = working_directory or "%h"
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
        "ProtectHome=read-only",
        "ProtectControlGroups=true",
        "ProtectKernelTunables=true",
        "ProtectKernelModules=true",
        "RestrictSUIDSGID=true",
    ]
    if env_file:
        lines.append(f"EnvironmentFile={env_file}")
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
    target.write_text(render_systemd_user_unit(exec_start=exec_start, **kwargs), encoding="utf-8")
    return target
