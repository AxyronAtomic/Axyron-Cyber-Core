#!/usr/bin/env python3
"""Provision the CORE license trust keyring from an independent trusted source."""
from __future__ import annotations

import argparse
import os
import shutil
import stat
import tempfile
from pathlib import Path

from core.licensing.keyring import load_trusted_public_keys


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate and atomically provision the pinned CORE license public-key keyring."
    )
    parser.add_argument("--source", required=True, help="independently obtained trusted keyring JSON")
    parser.add_argument("--destination", required=True, help="installation trust directory keyring path")
    args = parser.parse_args()

    source = Path(args.source).expanduser()
    destination = Path(args.destination).expanduser()
    if source.is_symlink() or not source.is_file():
        raise SystemExit("Trusted source must be a regular non-symlink file.")
    if destination.exists() and destination.is_symlink():
        raise SystemExit("Destination must not be a symlink.")
    if source.resolve() == destination.resolve():
        raise SystemExit("Source and destination must be different files.")

    # Validate structure and canonical Ed25519 public-key encodings before copy.
    keys = load_trusted_public_keys(source)
    if not keys:
        raise SystemExit("Refusing to provision an empty trust keyring.")

    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.parent.is_symlink():
        raise SystemExit("Trust directory must not be a symlink.")
    os.chmod(destination.parent, 0o700)

    fd, temporary_name = tempfile.mkstemp(
        prefix=".core-license-keys-", suffix=".tmp", dir=destination.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as handle, source.open("rb") as input_file:
            shutil.copyfileobj(input_file, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, stat.S_IRUSR | stat.S_IWUSR)
        # Re-parse the copied bytes before the atomic replacement.
        copied_keys = load_trusted_public_keys(temporary)
        if copied_keys != keys:
            raise SystemExit("Provisioned keyring differs from the validated source.")
        os.replace(temporary, destination)
        os.chmod(destination, stat.S_IRUSR | stat.S_IWUSR)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass

    print(f"Validated {len(keys)} trusted public key(s) and provisioned keyring: {destination}")
    print("The source must have been obtained through an independently authenticated channel.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
