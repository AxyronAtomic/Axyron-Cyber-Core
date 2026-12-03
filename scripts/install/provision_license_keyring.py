from __future__ import annotations

import argparse
import os
import secrets
import stat
from pathlib import Path

from core.licensing.keyring import load_trusted_public_keys

_MAX_KEYRING_BYTES = 16 * 1024


def _copy_source_to_fd(source_fd: int, destination_fd: int) -> None:
    total = 0
    while True:
        chunk = os.read(source_fd, 4096)
        if not chunk:
            break
        total += len(chunk)
        if total > _MAX_KEYRING_BYTES:
            raise SystemExit("Trusted keyring source exceeds the 16 KiB limit.")
        view = memoryview(chunk)
        while view:
            written = os.write(destination_fd, view)
            if written <= 0:
                raise OSError("Unable to write the staged keyring.")
            view = view[written:]
    os.fsync(destination_fd)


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
    if not source.is_absolute() or not destination.is_absolute():
        raise SystemExit("Source and destination paths must be absolute.")
    if source == destination:
        raise SystemExit("Source and destination must be different files.")

    source_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        source_fd = os.open(source, source_flags)
    except OSError:
        raise SystemExit("Trusted source cannot be opened safely.") from None

    temporary: Path | None = None
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.parent.is_symlink():
            raise SystemExit("Trust directory must not be a symlink.")

        source_info = os.fstat(source_fd)
        if not stat.S_ISREG(source_info.st_mode) or source_info.st_size > _MAX_KEYRING_BYTES:
            raise SystemExit("Trusted source must be a regular file no larger than 16 KiB.")
        try:
            existing = os.lstat(destination)
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            raise SystemExit("Existing destination must be a regular non-symlink file.")
        if existing is not None and source_info.st_dev == existing.st_dev and source_info.st_ino == existing.st_ino:
            raise SystemExit("Source and destination resolve to the same file.")

        directory_mode = 0o755 if args.public_readable else 0o700
        file_mode = 0o644 if args.public_readable else 0o600
        os.chmod(destination.parent, directory_mode)

        temporary = destination.parent / f".core-license-keys-{secrets.token_hex(12)}.tmp"
        temp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        temp_fd = os.open(temporary, temp_flags, 0o600)
        try:
            _copy_source_to_fd(source_fd, temp_fd)
        finally:
            os.close(temp_fd)

        source_after = os.fstat(source_fd)
        source_before_identity = (
            source_info.st_dev, source_info.st_ino, source_info.st_size,
            source_info.st_mtime_ns, source_info.st_ctime_ns,
        )
        source_after_identity = (
            source_after.st_dev, source_after.st_ino, source_after.st_size,
            source_after.st_mtime_ns, source_after.st_ctime_ns,
        )
        if source_before_identity != source_after_identity:
            raise SystemExit("Trusted source changed while it was being copied; refusing provisioning.")

        os.chmod(temporary, 0o600)
        copied_keys = load_trusted_public_keys(temporary)
        if not copied_keys:
            raise SystemExit("Refusing to provision an empty trust keyring.")
        os.chmod(temporary, file_mode)
        os.replace(temporary, destination)
        temporary = None
        try:
            directory_fd = os.open(destination.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            # Directory fsync is not available on every supported OS.
            pass
    finally:
        os.close(source_fd)
        if temporary is not None:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass

    print(f"Validated {len(copied_keys)} trusted public key(s) and provisioned keyring: {destination}")
    print("The source must have been obtained through an independently authenticated channel.")
    if args.public_readable:
        print("The public trust file is readable by the unprivileged service account.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
