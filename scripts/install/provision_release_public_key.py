"""Fetch and provision the public release trust anchor from AXYRON Platform."""
from __future__ import annotations

import json
import os
import ssl
import stat
import sys
import tempfile
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPSHandler, HTTPRedirectHandler, Request, build_opener

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DEFAULT_URL = "https://api.axyronatomic.com/api/core/release/public-key"
_REPARSE_ATTRIBUTE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def _reject_reparse_chain(path: Path) -> None:
    """Reject symlinks and Windows reparse points in every existing path component."""
    absolute = Path(os.path.abspath(path))
    for item in reversed((absolute, *absolute.parents)):
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        if (
            stat.S_ISLNK(info.st_mode)
            or bool(getattr(info, "st_file_attributes", 0) & _REPARSE_ATTRIBUTE)
            or bool(getattr(item, "is_junction", lambda: False)())
        ):
            raise ValueError(f"release trust path contains a symlink/reparse point: {item}")


class RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPError(req.full_url, code, "Redirects are not accepted for trust-key bootstrap", headers, fp)


def fetch_public_key() -> bytes:
    url = os.environ.get("AXYRON_RELEASE_PUBLIC_KEY_URL", DEFAULT_URL).strip()
    parsed = urlparse(url)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Release public-key URL has an invalid port") from exc
    if (
        parsed.scheme != "https"
        or parsed.hostname != "api.axyronatomic.com"
        or port not in (None, 443)
        or parsed.username
        or parsed.password
        or parsed.path != "/api/core/release/public-key"
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "Release public-key URL must use the exact trusted AXYRON Platform HTTPS endpoint"
        )
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "Axyron-Core-Installer/1"})
    opener = build_opener(HTTPSHandler(context=ssl.create_default_context()), RejectRedirects())
    with opener.open(request, timeout=15) as response:
        if response.status != 200:
            raise ValueError("Platform did not return a release public key")
        raw = response.read(16_385)
    if len(raw) > 16_384:
        raise ValueError("Platform release-key response is too large")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict) or payload.get("ok") is not True or payload.get("algorithm") != "Ed25519":
        raise ValueError("Platform release-key response is invalid")
    value = payload.get("publicKeyPem")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Platform response omitted the release public key")
    return value.replace("\\n", "\n").encode("utf-8")


def main() -> int:
    try:
        raw = fetch_public_key()
        key = serialization.load_pem_public_key(raw)
    except (OSError, ValueError, TypeError, UnicodeError, URLError, HTTPError, json.JSONDecodeError) as exc:
        print(f"Could not retrieve trusted AXYRON release public key: {exc}", file=sys.stderr)
        return 2
    if not isinstance(key, Ed25519PublicKey):
        print("Platform release public key must be Ed25519.", file=sys.stderr)
        return 3

    if len(sys.argv) != 2:
        print("Usage: provision_release_public_key.py DESTINATION", file=sys.stderr)
        return 2
    destination = Path(os.path.abspath(Path(sys.argv[1]).expanduser()))
    try:
        _reject_reparse_chain(destination.parent)
        destination.parent.mkdir(parents=True, exist_ok=True)
        _reject_reparse_chain(destination.parent)
        if destination.exists() or destination.is_symlink():
            _reject_reparse_chain(destination)
            existing = destination.lstat()
            if not stat.S_ISREG(existing.st_mode):
                raise ValueError("release trust destination must be a regular file")
    except (OSError, ValueError) as exc:
        print(f"Release trust destination is unsafe: {exc}", file=sys.stderr)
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
        if os.name == "posix":
            directory_fd = os.open(destination.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
    print(f"Provisioned AXYRON Platform Ed25519 release public key: {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
