#!/usr/bin/env python3
"""Safely stop and replace only the managed macOS program runtime during PKG upgrade."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import stat
import subprocess


MANAGED = ("venv", "bin", "python", "share")
LABEL = "com.axyron.atomic-core"


def _validate_prefix(prefix: Path) -> Path:
    home = Path.home().resolve(strict=True)
    expected = home / "Library" / "Application Support" / "Axyron-Core"
    if prefix != expected or not prefix.is_absolute():
        raise ValueError("PKG upgrade prefix must be the current user's managed Application Support directory")
    current = home
    for component in ("Library", "Application Support", "Axyron-Core"):
        current = current / component
        if current.exists() or current.is_symlink():
            info = current.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise ValueError(f"unsafe macOS upgrade path component: {current}")
    return expected


def _remove_managed(prefix: Path) -> None:
    if not getattr(shutil.rmtree, "avoids_symlink_attacks", False):
        raise RuntimeError("this Python build lacks symlink-attack-resistant recursive removal")

    targets = []
    for name in MANAGED:
        target = prefix / name
        if not (target.exists() or target.is_symlink()):
            continue
        info = target.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"managed program path is not a real directory: {target}")
        root_device = info.st_dev
        for current, directories, files in os.walk(target, followlinks=False):
            current_path = Path(current)
            if current_path.stat(follow_symlinks=False).st_dev != root_device:
                raise ValueError(f"managed runtime crosses a mounted filesystem: {current_path}")
            for name in directories:
                child = current_path / name
                child_info = child.lstat()
                if not stat.S_ISLNK(child_info.st_mode) and child_info.st_dev != root_device:
                    raise ValueError(f"managed runtime crosses a mounted filesystem: {child}")
        targets.append(target)

    for target in targets:
        shutil.rmtree(target)
        if target.exists() or target.is_symlink():
            raise RuntimeError(f"managed program directory remains after removal: {target}")


def prepare(prefix: Path) -> None:
    prefix = _validate_prefix(prefix)
    if not prefix.exists():
        print("No previous AXYRON macOS runtime; first installation requires no cleanup.")
        return

    existing = [prefix / name for name in MANAGED if (prefix / name).exists() or (prefix / name).is_symlink()]
    if not existing:
        print("No managed AXYRON program runtime exists; customer data was left untouched.")
        return

    venv_python = prefix / "venv" / "bin" / "python"
    uninstaller = prefix / "share" / "axyron-core" / "installer" / "uninstall_launchd_user.py"
    launch_agent = Path.home() / "Library" / "LaunchAgents" / f"{LABEL}.plist"
    if launch_agent.exists() or launch_agent.is_symlink():
        if not venv_python.exists() or not os.access(venv_python, os.X_OK):
            raise RuntimeError("cannot safely stop the existing LaunchAgent because managed Python is unavailable")
        resolved_python = venv_python.resolve(strict=True)
        if not resolved_python.is_relative_to(prefix.resolve(strict=True)):
            raise RuntimeError("existing managed Python resolves outside the installation prefix")
        if not uninstaller.is_file() or uninstaller.is_symlink():
            raise RuntimeError("trusted launchd uninstaller is missing; refusing to replace a potentially running runtime")
        subprocess.run([str(venv_python), str(uninstaller), "--prefix", str(prefix)], check=True)

    domain = f"gui/{os.getuid()}"
    loaded = subprocess.run(
        ["launchctl", "print", f"{domain}/{LABEL}"],
        check=False, capture_output=True, text=True,
    )
    if loaded.returncode == 0:
        stopped = subprocess.run(
            ["launchctl", "bootout", f"{domain}/{LABEL}"],
            check=False, capture_output=True, text=True,
        )
        if stopped.returncode != 0:
            raise RuntimeError("launchd refused to stop the previous service; refusing to replace its runtime")
        loaded = subprocess.run(
            ["launchctl", "print", f"{domain}/{LABEL}"],
            check=False, capture_output=True, text=True,
        )
    if loaded.returncode == 0:
        raise RuntimeError("previous LaunchAgent remains loaded; refusing to replace its runtime")
    diagnostic = f"{loaded.stdout}\\n{loaded.stderr}".casefold()
    if "could not find service" not in diagnostic and "service not found" not in diagnostic:
        raise RuntimeError("could not verify that the previous LaunchAgent is stopped; refusing runtime replacement")

    _remove_managed(prefix)
    print("Stopped the previous LaunchAgent and removed only managed program directories.")
    print("Customer config, trust/keyring, state, and logs were preserved.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.prefix)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
