"""Safely stage a release-signed Integrity Guardian manifest on Windows."""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
from pathlib import Path

# Keep provisioning aligned with IntegrityManifest.read(): Debian manifests
# may include the complete embedded CPython runtime as well as app files.
_MAX_BYTES = 32 * 1024 * 1024


def _reject_reparse_chain(path: Path) -> None:
    absolute = Path(os.path.abspath(path))
    for item in reversed((absolute, *absolute.parents)):
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        attributes = getattr(info, "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        if stat.S_ISLNK(info.st_mode) or attributes & reparse_flag:
            raise ValueError(f"refusing symlink/reparse point in manifest path: {item}")


def provision(source: Path, destination: Path) -> None:
    _reject_reparse_chain(source)
    info = source.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size <= 0 or info.st_size > _MAX_BYTES:
        raise ValueError("manifest source must be a regular file no larger than 32 MiB")
    raw = source.read_bytes()
    payload = json.loads(raw.decode("utf-8"))
    if (
        not isinstance(payload, dict)
        or not isinstance(payload.get("version"), str)
        or not payload["version"].strip()
        or not isinstance(payload.get("signature"), str)
        or not payload["signature"]
        or not isinstance(payload.get("files"), list)
        or not payload["files"]
    ):
        raise ValueError("manifest JSON structure is invalid")
    for entry in payload["files"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str) or not isinstance(entry.get("sha256"), str):
            raise ValueError("manifest contains an invalid file entry")
    _reject_reparse_chain(destination.parent)
    destination.parent.mkdir(parents=True, exist_ok=True)
    _reject_reparse_chain(destination.parent)
    if destination.exists() or destination.is_symlink():
        _reject_reparse_chain(destination)
        if not destination.is_file():
            raise ValueError("manifest destination must be a regular file")
    fd, temporary = tempfile.mkstemp(prefix=".axyron-integrity-manifest-", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: provision_integrity_manifest.py SOURCE DESTINATION", file=sys.stderr)
        return 2
    try:
        provision(Path(sys.argv[1]).expanduser(), Path(sys.argv[2]).expanduser())
    except (OSError, ValueError, TypeError, UnicodeError) as exc:
        print(f"Could not stage Windows Integrity Guardian manifest: {exc}", file=sys.stderr)
        return 3
    print(f"Staged signed Integrity Guardian manifest: {sys.argv[2]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
