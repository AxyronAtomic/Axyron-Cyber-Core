"""Provision the independently delivered Ed25519 Integrity Guardian trust anchor."""
from __future__ import annotations

import os
import stat
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def _reject_reparse_chain(path: Path) -> None:
    absolute = Path(os.path.abspath(path))
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    for item in reversed((absolute, *absolute.parents)):
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        attrs = getattr(info, "st_file_attributes", 0)
        if stat.S_ISLNK(info.st_mode) or attrs & reparse:
            raise ValueError(f"refusing symlink/reparse point in trust path: {item}")


def provision(source: Path, destination: Path) -> None:
    _reject_reparse_chain(source)
    info = source.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size <= 0 or info.st_size > 16 * 1024:
        raise ValueError("integrity public-key source must be a regular file of at most 16 KiB")
    raw = source.read_bytes()
    key = serialization.load_pem_public_key(raw)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("integrity trust anchor must be an Ed25519 public key")
    canonical = key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    _reject_reparse_chain(destination.parent)
    destination.parent.mkdir(parents=True, exist_ok=True)
    _reject_reparse_chain(destination.parent)
    if destination.exists() or destination.is_symlink():
        _reject_reparse_chain(destination)
        if not destination.is_file():
            raise ValueError("integrity trust destination must be a regular file")
    fd, temporary = tempfile.mkstemp(prefix=".axyron-integrity-key-", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(canonical)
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
        print("Usage: provision_integrity_public_key.py SOURCE DESTINATION", file=sys.stderr)
        return 2
    try:
        provision(Path(sys.argv[1]).expanduser(), Path(sys.argv[2]).expanduser())
    except (OSError, ValueError, TypeError) as exc:
        print(f"Could not provision Integrity Guardian trust anchor: {exc}", file=sys.stderr)
        return 3
    print(f"Provisioned Integrity Guardian Ed25519 public key: {sys.argv[2]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
