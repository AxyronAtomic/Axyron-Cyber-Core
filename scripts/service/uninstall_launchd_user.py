#!/usr/bin/env python3
"""Remove only the Axyron Core per-user launchd agent definition."""
from __future__ import annotations

import argparse
import os
import plistlib
from pathlib import Path
import stat
import subprocess


LABEL = "com.axyron.atomic-core"
PLIST_NAME = f"{LABEL}.plist"


def _require_real_directory_chain(path: Path, field: str) -> Path:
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


def _open_agents_directory() -> int:
    home = Path.home().resolve(strict=True)
    agents = home / "Library" / "LaunchAgents"
    _require_real_directory_chain(agents, "LaunchAgents")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(agents, flags)
    except OSError as exc:
        raise ValueError("cannot securely open the LaunchAgents directory") from exc
    if not stat.S_ISDIR(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError("LaunchAgents is not a directory")
    return fd


def uninstall(prefix: Path) -> bool:
    prefix = prefix.expanduser()
    if not prefix.is_absolute():
        raise ValueError("installation prefix must be absolute")
    _require_real_directory_chain(prefix, "installation prefix")
    expected_executable = str(prefix / "venv" / "bin" / "axyron-core")

    agents_fd = _open_agents_directory()
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            plist_fd = os.open(PLIST_NAME, flags, dir_fd=agents_fd)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise ValueError("cannot open launchd definition without following symlinks") from exc

        try:
            info = os.fstat(plist_fd)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("launchd definition is not a regular file")
            with os.fdopen(plist_fd, "rb", closefd=False) as stream:
                payload = plistlib.load(stream)
        except (OSError, plistlib.InvalidFileException, ValueError) as exc:
            raise ValueError("cannot verify ownership of the existing launchd definition") from exc
        finally:
            os.close(plist_fd)

        if not isinstance(payload, dict):
            raise ValueError("launchd definition root must be a dictionary")
        arguments = payload.get("ProgramArguments")
        if (
            payload.get("Label") != LABEL
            or not isinstance(arguments, list)
            or not arguments
            or arguments[0] != expected_executable
        ):
            raise ValueError("launchd definition does not belong to this Axyron Core installation")

        domain = f"gui/{os.getuid()}"
        loaded = subprocess.run(
            ["launchctl", "print", f"{domain}/{LABEL}"],
            check=False, capture_output=True, text=True,
        )
        if loaded.returncode == 0:
            stopped = subprocess.run(
                ["launchctl", "bootout", domain, str(Path.home() / "Library" / "LaunchAgents" / PLIST_NAME)],
                check=False, capture_output=True, text=True,
            )
            if stopped.returncode != 0:
                raise RuntimeError("launchd refused to unload the agent; plist and application data were preserved")
        else:
            # A failed status query is not proof that the job is absent. Only
            # accept launchctl's explicit not-found response; permission,
            # IPC, domain, and other errors must preserve the definition.
            diagnostic = f"{loaded.stdout}\n{loaded.stderr}".casefold()
            if "could not find service" not in diagnostic and "service not found" not in diagnostic:
                raise RuntimeError("could not establish whether the launchd agent is loaded; plist and application data were preserved")

        # Inspect the directory entry without following it. If it changed since
        # the verified open, fail closed rather than deleting a replacement.
        current = os.stat(PLIST_NAME, dir_fd=agents_fd, follow_symlinks=False)
        if (
            not stat.S_ISREG(current.st_mode)
            or (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
        ):
            raise ValueError("launchd definition changed during uninstall; refusing removal")
        os.unlink(PLIST_NAME, dir_fd=agents_fd)
        os.fsync(agents_fd)
        return True
    finally:
        os.close(agents_fd)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", required=True, type=Path)
    args = parser.parse_args()
    removed = uninstall(args.prefix)
    print("Axyron Core launchd agent definition removed." if removed else "No Axyron Core launchd definition was installed.")
    print("Application files, runtime, license state, configuration, logs and databases were preserved.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
