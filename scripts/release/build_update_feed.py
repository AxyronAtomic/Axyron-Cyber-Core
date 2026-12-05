#!/usr/bin/env python3
"""Build a signed per-platform update-channel document.

The publisher private key must be provisioned outside the repository. This
script emits public metadata only; it never uploads or publishes the document.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import stat
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.service.update import read_manifest
from core.service.updater import _canonical_feed, _parse_version

_SCHEMA = "axyron-core-update-feed-v1"


def _https_url(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https" or not parsed.hostname
        or parsed.username is not None or parsed.password is not None
        or parsed.fragment
    ):
        raise ValueError("published update URLs must be HTTPS URLs without credentials or fragments")
    return value


def build_feed_document(
    *,
    manifest_path: str | Path,
    artifact_path: str | Path,
    private_key_path: str | Path,
    channel: str,
    platform: str,
    manifest_url: str,
    artifact_url: str,
    output_path: str | Path,
    valid_days: int = 7,
    now: datetime | None = None,
) -> Path:
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", channel):
        raise ValueError("channel must be a lowercase identifier")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", platform):
        raise ValueError("platform must be a lowercase identifier")
    if type(valid_days) is not int or not 1 <= valid_days <= 30:
        raise ValueError("valid_days must be between 1 and 30")
    manifest_url = _https_url(manifest_url)
    artifact_url = _https_url(artifact_url)

    key_path = Path(private_key_path).expanduser()
    if key_path.is_symlink() or not key_path.is_file():
        raise ValueError("publisher private key must be a regular non-symlink file")
    if os.name == "posix" and stat.S_IMODE(key_path.stat().st_mode) & 0o077:
        raise ValueError("publisher private key permissions must be owner-only (0600)")
    key_bytes = key_path.read_bytes()
    key = serialization.load_pem_private_key(key_bytes, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("publisher private key must be Ed25519")
    public_key = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    manifest_file = Path(manifest_path).expanduser()
    artifact_file = Path(artifact_path).expanduser()
    if manifest_file.is_symlink() or not manifest_file.is_file():
        raise ValueError("release manifest must be a regular non-symlink file")
    if artifact_file.is_symlink() or not artifact_file.is_file():
        raise ValueError("release artifact must be a regular non-symlink file")
    manifest = read_manifest(manifest_file)
    _parse_version(manifest.version)
    if not manifest.verify_signature(public_key):
        raise ValueError("release manifest signature does not match the supplied publisher key")
    declared = manifest.artifact_for_path(artifact_file)
    if declared is None or not manifest.verify_sha256(artifact_file):
        raise ValueError("artifact path or SHA-256 does not match the signed release manifest")
    artifact_size = artifact_file.stat().st_size
    if artifact_size <= 0 or artifact_size > 512 * 1024 * 1024:
        raise ValueError("artifact size is outside the update channel limit")

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    current = current.astimezone(timezone.utc)
    payload = {
        "schema": _SCHEMA,
        "channel": channel,
        "platform": platform,
        "version": manifest.version,
        "published_at": current.isoformat().replace("+00:00", "Z"),
        "expires_at": (current + timedelta(days=valid_days)).isoformat().replace("+00:00", "Z"),
        "manifest_url": manifest_url,
        "artifact_url": artifact_url,
        "artifact_path": declared.artifact,
        "artifact_sha256": declared.sha256,
        "artifact_size": artifact_size,
    }
    signature = base64.b64encode(key.sign(_canonical_feed(payload))).decode("ascii")
    document = json.dumps(
        {**payload, "signature": signature},
        sort_keys=True,
        indent=2,
        ensure_ascii=True,
    ).encode("utf-8") + b"\n"

    output = Path(output_path).expanduser()
    if output.is_symlink():
        raise ValueError("update feed output must not be a symlink")
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix=".update-feed-", dir=output.parent)
    try:
        if os.name == "posix":
            os.fchmod(descriptor, 0o644)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(document)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, output)
        if os.name == "posix":
            directory_fd = os.open(output.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    except Exception:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--artifact", required=True)
    parser.add_argument("--private-key", required=True)
    parser.add_argument("--channel", required=True)
    parser.add_argument("--platform", required=True)
    parser.add_argument("--manifest-url", required=True)
    parser.add_argument("--artifact-url", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--valid-days", type=int, default=7)
    args = parser.parse_args()
    result = build_feed_document(
        manifest_path=args.manifest,
        artifact_path=args.artifact,
        private_key_path=args.private_key,
        channel=args.channel,
        platform=args.platform,
        manifest_url=args.manifest_url,
        artifact_url=args.artifact_url,
        output_path=args.output,
        valid_days=args.valid_days,
    )
    print(f"Signed update feed written: {result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
