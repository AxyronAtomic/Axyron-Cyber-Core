#!/usr/bin/env python3
"""Remove only the Axyron Core per-user launchd agent definition."""
from __future__ import annotations

import argparse
import os
import plistlib
from pathlib import Path
import subprocess
import sys

LABEL = "com.axyron.atomic-core"


def uninstall(prefix: Path) -> bool:
    prefix = prefix.expanduser()
    if prefix.is_symlink() or not prefix.is_absolute():
        raise ValueError("installation prefix must be absolute and must not be a symlink")
    prefix = prefix.resolve(strict=True)
    expected_executable = str(prefix / "venv" / "bin" / "axyron-core")
    home = Path.home().resolve(strict=True)
    agents = home / "Library" / "LaunchAgents"
    target = agents / f"{LABEL}.plist"

    if target.is_symlink():
        raise ValueError("refusing to remove a symlink launchd definition")
    if not target.exists():
        return False
    if not target.is_file():
        raise ValueError("launchd definition is not a regular file")

    try:
        with target.open("rb") as stream:
            payload = plistlib.load(stream)
    except (OSError, plistlib.InvalidFileException, ValueError) as exc:
        raise ValueError("cannot verify ownership of the existing launchd definition") from exc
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
            ["launchctl", "bootout", domain, str(target)],
            check=False, capture_output=True, text=True,
        )
        if stopped.returncode != 0:
            raise RuntimeError("launchd refused to unload the agent; plist and application data were preserved")

    # Re-check immediately before unlink; never follow a replaced symlink.
    if target.is_symlink() or not target.is_file():
        raise ValueError("launchd definition changed during uninstall; refusing removal")
    target.unlink()
    return True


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
