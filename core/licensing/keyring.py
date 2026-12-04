"""Load an explicitly provisioned local Ed25519 public-key trust set."""
from __future__ import annotations

import base64
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

_KID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_B64 = re.compile(r"^[A-Za-z0-9_-]{43}$")
_MAX_FILE_BYTES = 16 * 1024


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate signing key ID")
        result[key] = value
    return result


def load_trusted_public_keys(path: str | Path) -> dict[str, bytes]:
    """Load key-ID -> canonical unpadded base64url raw Ed25519 public key.

    This file is a trust anchor and must be provisioned through a trusted,
    integrity-protected installation/update channel, never downloaded alongside
    a lease or accepted from an untrusted account/session.
    """
    if not isinstance(path, (str, Path)) or not str(path).strip():
        raise ValueError("trusted public key file path is required")
    target = Path(path).expanduser()
    try:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
        if os.name == "posix":
            flags |= getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_FILE_BYTES:
                raise ValueError("trusted public key file is missing, not regular, or too large")
            chunks = bytearray()
            while len(chunks) <= _MAX_FILE_BYTES:
                chunk = os.read(fd, min(4096, _MAX_FILE_BYTES + 1 - len(chunks)))
                if not chunk:
                    break
                chunks.extend(chunk)
            if len(chunks) > _MAX_FILE_BYTES:
                raise ValueError("trusted public key file is too large")
        finally:
            os.close(fd)
        raw = bytes(chunks).decode("utf-8")
        data = json.loads(raw, object_pairs_hook=_unique_pairs)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise ValueError("trusted public key file is invalid or unavailable") from None
    if not isinstance(data, dict) or not data or len(data) > 32:
        raise ValueError("trusted public key file must contain 1-32 keys")
    result: dict[str, bytes] = {}
    for key_id, encoded in data.items():
        if not isinstance(key_id, str) or not _KID.fullmatch(key_id):
            raise ValueError("trusted public key file contains an invalid key ID")
        if not isinstance(encoded, str) or not _B64.fullmatch(encoded):
            raise ValueError("trusted public key file contains an invalid public key")
        try:
            decoded = base64.urlsafe_b64decode(encoded + "=")
        except (ValueError, UnicodeEncodeError):
            raise ValueError("trusted public key file contains an invalid public key") from None
        if len(decoded) != 32 or base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != encoded:
            raise ValueError("trusted public key file contains a non-canonical public key")
        result[key_id] = decoded
    return result
