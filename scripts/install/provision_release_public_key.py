"""Provision the AXYRON release-manifest public trust anchor from AXYRON Platform.

The platform sends only the Ed25519 PUBLIC key in
AXYRON_RELEASE_PUBLIC_KEY_PEM. Never send or accept the private signing key.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def main() -> int:
    value = os.environ.get("AXYRON_RELEASE_PUBLIC_KEY_PEM", "")
    if not value.strip():
        print("AXYRON_RELEASE_PUBLIC_KEY_PEM was not supplied by AXYRON Platform.", file=sys.stderr)
        return 2

    raw = value.replace("\\n", "\n").encode("utf-8")
    try:
        key = serialization.load_pem_public_key(raw)
    except Exception:
        print("Platform release public key is not valid PEM.", file=sys.stderr)
        return 3
    if not isinstance(key, Ed25519PublicKey):
        print("Platform release public key must be Ed25519.", file=sys.stderr)
        return 3

    destination = Path(sys.argv[1]).expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.parent.is_symlink() or destination.is_symlink():
        print("Release trust destination must not be a symlink.", file=sys.stderr)
        return 4

    canonical = key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fd, temp_name = tempfile.mkstemp(prefix=".axyron-release-key-", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(canonical)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp_name, 0o644)
        os.replace(temp_name, destination)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
    print(f"Provisioned AXYRON Platform Ed25519 release public key: {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
