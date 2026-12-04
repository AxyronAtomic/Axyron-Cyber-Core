#!/usr/bin/env python3
"""Install the per-user launchd agent definition for Axyron Core."""
from __future__ import annotations

import argparse
import os
import plistlib
import stat
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from core.service.os_service import render_launchd_plist  # noqa: E402


LABEL = "com.axyron.atomic-core"


def _require_real_directory_chain(path: Path, field: str) -> Path:
    """Reject symlinked path components instead of silently resolving them."""
    if not path.is_absolute():
        raise ValueError(f"{field} must be absolute")
    current = Path(path.anchor)
    for component in path.parts[1:]:
        current = current / component
        try:
            info = current.lstat()
        except FileNotFoundError as exc:
            raise ValueError(f"{field} component does not exist: {current}") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"{field} contains a symlink or non-directory component: {current}")
    return path


def _require_regular_file(path: Path, field: str) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"{field} does not exist: {path}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError(f"{field} must be a regular non-symlink file: {path}")


def install(prefix: Path) -> Path:
    prefix = prefix.expanduser()
    if not prefix.is_absolute():
        raise ValueError("installation prefix must be absolute")
    _require_real_directory_chain(prefix, "installation prefix")

    home = Path.home().resolve(strict=True)
    agents = home / "Library" / "LaunchAgents"
    library = home / "Library"
    if library.exists() or library.is_symlink():
        _require_real_directory_chain(library, "user Library")
    agents.mkdir(mode=0o700, parents=True, exist_ok=True)
    _require_real_directory_chain(agents, "LaunchAgents")
    target = agents / f"{LABEL}.plist"
    if target.is_symlink():
        raise ValueError("refusing to replace a symlink launchd plist")
    if target.exists():
        _require_regular_file(target, "existing launchd plist")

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
    _require_regular_file(executable, "managed CORE executable")
    _require_regular_file(config, "CORE service config")

    logs = prefix / "logs"
    logs.mkdir(mode=0o700, exist_ok=True)
    _require_real_directory_chain(logs, "CORE logs path")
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
