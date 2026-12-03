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
        description="Provision the CORE license public-key keyring from an independent trusted source."
    )
    parser.add_argument("--source", required=True, help="independently obtained trusted keyring JSON")
    parser.add_argument("--destination", required=True, help="installation trust directory keyring path")
    parser.add_argument(
        "--public-readable",
        action="store_true",
        help="make the public trust file readable by the unprivileged service account",
    )
    args = parser.parse_args()

    source = Path(args.source).expanduser()
    destination = Path(args.destination).expanduser()
    if source.is_symlink() or not source.is_file():
        raise SystemExit("Trusted source must be a regular non-symlink file.")
    if destination.exists() and destination.is_symlink():
        raise SystemExit("Destination must not be a symlink.")
    if source.resolve() == destination.resolve():
        raise SystemExit("Source and destination must be different files.")

    keys = load_trusted_public_keys(source)
    if not keys:
        raise SystemExit("Refusing to provision an empty trust keyring.")

    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.parent.is_symlink():
        raise SystemExit("Trust directory must not be a symlink.")
    directory_mode = 0o755 if args.public_readable else 0o700
    file_mode = stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH if args.public_readable else stat.S_IRUSR | stat.S_IWUSR
    os.chmod(destination.parent, directory_mode)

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
        copied_keys = load_trusted_public_keys(temporary)
        if copied_keys != keys:
            raise SystemExit("Provisioned keyring differs from the validated source.")
        os.replace(temporary, destination)
        os.chmod(destination, file_mode)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass

    print(f"Validated {len(keys)} trusted public key(s) and provisioned keyring: {destination}")
    print("The source must have been obtained through an independently authenticated channel.")
    if args.public_readable:
        print("The public trust file is readable by the unprivileged service account.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
