#!/usr/bin/env python3
"""Install the per-user launchd agent definition for Axyron Core."""
from __future__ import annotations

import argparse
import os
import plistlib
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from core.service.os_service import render_launchd_plist  # noqa: E402


LABEL = "com.axyron.atomic-core"


def install(prefix: Path) -> Path:
    prefix = prefix.expanduser()
    if prefix.is_symlink():
        raise ValueError("installation prefix must not be a symlink")
    if not prefix.is_absolute():
        raise ValueError("installation prefix must be absolute")
    prefix = prefix.resolve(strict=True)
    if not prefix.is_dir():
        raise ValueError("installation prefix must be a directory")

    home = Path.home().resolve(strict=True)
    agents = home / "Library" / "LaunchAgents"
    agents.mkdir(mode=0o700, parents=True, exist_ok=True)
    if agents.is_symlink() or not agents.is_dir():
        raise ValueError("LaunchAgents must be a real directory, not a symlink")
    target = agents / f"{LABEL}.plist"
    if target.is_symlink():
        raise ValueError("refusing to replace a symlink launchd plist")
    if target.exists() and not target.is_file():
        raise ValueError("existing launchd plist is not a regular file")

    executable = prefix / "venv" / "bin" / "axyron-core"
    if target.exists():
        try:
            with target.open("rb") as existing_stream:
                existing = plistlib.load(existing_stream)
        except (OSError, plistlib.InvalidFileException, ValueError) as exc:
            raise ValueError("existing launchd plist cannot be safely attributed to Axyron Core") from exc
        if not isinstance(existing, dict):
            raise ValueError("existing launchd plist root must be a dictionary")
        existing_args = existing.get("ProgramArguments")
        if (
            existing.get("Label") != LABEL
            or not isinstance(existing_args, list)
            or not existing_args
            or existing_args[0] != str(executable)
        ):
            raise ValueError("existing launchd plist belongs to a different installation; refusing overwrite")
    config = prefix / "config" / "service.json"
    if not executable.is_file() or executable.is_symlink():
        raise FileNotFoundError(f"managed CORE executable not found: {executable}")
    if not config.is_file() or config.is_symlink():
        raise FileNotFoundError(f"CORE service config not found: {config}")

    logs = prefix / "logs"
    logs.mkdir(mode=0o700, exist_ok=True)
    if logs.is_symlink() or not logs.is_dir():
        raise ValueError("CORE logs path must be a real directory")
    plist = render_launchd_plist(
        label=LABEL,
        program_arguments=[str(executable), "serve", "--config", str(config)],
        working_directory=str(prefix),
        stdout_path=str(logs / "launchd.stdout.log"),
        stderr_path=str(logs / "launchd.stderr.log"),
    )

    fd, temporary = tempfile.mkstemp(prefix=f".{LABEL}.", suffix=".tmp", dir=agents)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(plist)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
        dir_fd = os.open(agents, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
    return target


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", required=True, type=Path)
    args = parser.parse_args()
    target = install(args.prefix)
    print(f"Installed per-user launchd agent definition: {target}")
    print(f"After activating the CORE license, load it with: launchctl bootstrap gui/$(id -u) '{target}'")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
