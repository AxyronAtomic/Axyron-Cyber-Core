#!/usr/bin/env python3
"""Crash-recoverable transaction for per-user macOS PKG runtime upgrades."""
from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

MANAGED = ("venv", "bin", "python", "share")
LABEL = "com.axyron.atomic-core"
PLIST_NAME = f"{LABEL}.plist"


def fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_json(path: Path, data: dict) -> None:
    fd, temporary = tempfile.mkstemp(prefix=".axyron-transaction-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
        fsync_dir(path.parent)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def paths(prefix: Path) -> tuple[Path, Path, Path, Path]:
    home = Path.home().resolve(strict=True)
    expected = home / "Library" / "Application Support" / "Axyron-Core"
    if not prefix.is_absolute() or prefix != expected:
        raise ValueError("transaction prefix must be the current user's managed Axyron-Core directory")
    current = home
    for part in ("Library", "Application Support"):
        current = current / part
        info = current.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"unsafe transaction path component: {current}")
    parent = expected.parent
    journal = parent / ".Axyron-Core.upgrade-transaction.json"
    backup = parent / ".Axyron-Core.upgrade-backup"
    plist = home / "Library" / "LaunchAgents" / PLIST_NAME
    return expected, journal, backup, plist


def real_directory(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError(f"managed path is not a real directory: {path}")
    return True


def remove_managed(path: Path) -> None:
    if not (path.exists() or path.is_symlink()):
        return
    if path.is_symlink() or not path.is_dir():
        raise ValueError(f"refusing to remove unsafe managed path: {path}")
    device = path.lstat().st_dev
    for root, dirs, files in os.walk(path, followlinks=False):
        current = Path(root)
        if current.lstat().st_dev != device:
            raise ValueError(f"managed runtime crosses a mounted filesystem: {current}")
        for name in dirs:
            child = current / name
            info = child.lstat()
            if stat.S_ISLNK(info.st_mode):
                continue
            if info.st_dev != device:
                raise ValueError(f"managed runtime crosses a mounted filesystem: {child}")
    shutil.rmtree(path)


def launchctl(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["/bin/launchctl", *args], capture_output=True, text=True, check=False)


def is_loaded(uid: int) -> bool:
    result = launchctl("print", f"gui/{uid}/{LABEL}")
    if result.returncode == 0:
        return True
    diagnostic = (result.stdout + "\n" + result.stderr).casefold()
    if "could not find service" in diagnostic or "service not found" in diagnostic:
        return False
    raise RuntimeError(f"cannot establish LaunchAgent state: {diagnostic.strip()}")


def write_plist_backup(plist: Path) -> str | None:
    if not (plist.exists() or plist.is_symlink()):
        return None
    info = plist.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError("existing LaunchAgent plist is not a regular file")
    return base64.b64encode(plist.read_bytes()).decode("ascii")


def restore_plist(plist: Path, encoded: str | None) -> None:
    if plist.exists() or plist.is_symlink():
        if plist.is_symlink() or not plist.is_file():
            raise ValueError("refusing to replace an unsafe LaunchAgent plist")
        plist.unlink()
    if encoded is None:
        return
    plist.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = base64.b64decode(encoded, validate=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{PLIST_NAME}.", dir=plist.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, plist)
        fsync_dir(plist.parent)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def bootout(uid: int) -> None:
    result = launchctl("bootout", f"gui/{uid}/{LABEL}")
    if result.returncode != 0 and is_loaded(uid):
        raise RuntimeError(f"launchd refused to stop the previous service: {result.stderr.strip()}")
    if is_loaded(uid):
        raise RuntimeError("previous LaunchAgent remains loaded after bootout")


def rollback(prefix: Path, journal: Path, backup: Path, plist: Path, data: dict) -> None:
    uid = int(data["uid"])
    if is_loaded(uid):
        result = launchctl("bootout", f"gui/{uid}/{LABEL}")
        if result.returncode != 0 and is_loaded(uid):
            raise RuntimeError("cannot stop the new LaunchAgent; preserving transaction backup")
    for name in MANAGED:
        destination = prefix / name
        saved = backup / name
        if saved.exists() or saved.is_symlink():
            remove_managed(destination)
            os.replace(saved, destination)
            fsync_dir(prefix)
        elif name not in data["previous_managed"]:
            remove_managed(destination)
    restore_plist(plist, data.get("previous_plist"))
    if data.get("previous_loaded") and plist.is_file():
        result = launchctl("bootstrap", f"gui/{uid}", str(plist))
        if result.returncode != 0 and not is_loaded(uid):
            raise RuntimeError(f"could not restore the previous LaunchAgent: {result.stderr.strip()}")
    if backup.exists():
        shutil.rmtree(backup)
    journal.unlink(missing_ok=True)
    fsync_dir(journal.parent)


def recover(prefix: Path) -> None:
    prefix, journal, backup, plist = paths(prefix)
    if not journal.exists():
        return
    data = json.loads(journal.read_text(encoding="utf-8"))
    if data.get("phase") == "committed":
        if backup.exists():
            shutil.rmtree(backup)
        journal.unlink()
        fsync_dir(journal.parent)
        return
    rollback(prefix, journal, backup, plist, data)


def prepare(prefix: Path) -> None:
    prefix, journal, backup, plist = paths(prefix)
    recover(prefix)
    if journal.exists() or backup.exists():
        raise RuntimeError("an unresolved AXYRON macOS upgrade transaction already exists")
    prefix.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if prefix.exists() and not prefix.is_dir():
        raise ValueError("existing AXYRON installation prefix is not a directory")
    if prefix.is_symlink():
        raise ValueError("existing AXYRON installation prefix is a symlink")
    prefix.mkdir(mode=0o700, exist_ok=True)
    previous = [name for name in MANAGED if real_directory(prefix / name)]
    uid = os.getuid()
    loaded = is_loaded(uid)
    encoded_plist = write_plist_backup(plist)
    backup.mkdir(mode=0o700)
    data = {
        "schema": 1,
        "phase": "prepared",
        "uid": uid,
        "previous_managed": previous,
        "previous_loaded": loaded,
        "previous_plist": encoded_plist,
    }
    atomic_json(journal, data)
    try:
        if loaded:
            bootout(uid)
        if plist.exists():
            plist.unlink()
            fsync_dir(plist.parent)
        data["phase"] = "installing"
        atomic_json(journal, data)
        for name in previous:
            os.replace(prefix / name, backup / name)
            fsync_dir(prefix)
            fsync_dir(backup)
        print("AXYRON macOS upgrade transaction prepared; previous runtime retained in recoverable backup.")
    except Exception:
        rollback(prefix, journal, backup, plist, data)
        raise


def healthcheck(prefix: Path) -> None:
    config_path = prefix / "config" / "service.json"
    config = json.loads(config_path.read_text(encoding="utf-8"))
    host = config.get("host", "127.0.0.1")
    port = config.get("port", 8765)
    if host not in ("127.0.0.1", "localhost") or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("CORE service health endpoint configuration is invalid or not loopback-only")
    url = f"http://127.0.0.1:{port}/health"
    last_error = "health endpoint did not respond"
    for _ in range(30):
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                payload = json.loads(response.read(4096))
            if payload.get("service") == "axyron-core" and payload.get("status") == "ok" and payload.get("api") == "v1":
                return
            last_error = f"unexpected CORE health response: {payload!r}"
        except Exception as exc:
            last_error = str(exc)
        time.sleep(1)
    raise RuntimeError(f"new CORE service failed its health check: {last_error}")


def commit(prefix: Path) -> None:
    prefix, journal, backup, plist = paths(prefix)
    data = json.loads(journal.read_text(encoding="utf-8"))
    for name in MANAGED:
        if not real_directory(prefix / name):
            raise RuntimeError(f"new package is incomplete; managed directory is missing: {name}")
    if not plist.is_file() or plist.is_symlink():
        raise RuntimeError("new LaunchAgent plist is missing or unsafe")
    if data.get("previous_loaded"):
        result = launchctl("bootstrap", f"gui/{data['uid']}", str(plist))
        if result.returncode != 0 and not is_loaded(int(data["uid"])):
            raise RuntimeError(f"new LaunchAgent could not be bootstrapped: {result.stderr.strip()}")
        healthcheck(prefix)
    data["phase"] = "committed"
    atomic_json(journal, data)
    if backup.exists():
        shutil.rmtree(backup)
    journal.unlink()
    fsync_dir(journal.parent)
    print("AXYRON macOS upgrade committed; previous runtime backup safely retired.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "commit", "rollback", "recover"))
    parser.add_argument("--prefix", required=True, type=Path)
    args = parser.parse_args()
    prefix, journal, backup, plist = paths(args.prefix)
    if args.action == "prepare":
        prepare(prefix)
    elif args.action == "commit":
        commit(prefix)
    elif args.action == "rollback":
        if journal.exists():
            rollback(prefix, journal, backup, plist, json.loads(journal.read_text(encoding="utf-8")))
    else:
        recover(prefix)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
