"""Signed update discovery and staged application for Axyron-Core.

The updater only downloads and verifies candidates. Applying an update is a
separate explicit operation and delegates activation/health-check/rollback to
the release lifecycle manager.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Callable

from core.service.lifecycle import LifecyclePaths, upgrade_release_with_health_check
from core.service.update import ReleaseManifest, read_manifest

_FEED_DOMAIN = "axyron-core-update-feed-v1"
_VERSION_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_FEED_BYTES = 64 * 1024
_MAX_MANIFEST_BYTES = 1024 * 1024
_DEFAULT_MAX_ARTIFACT_BYTES = 512 * 1024 * 1024


class UpdateError(RuntimeError):
    """Raised when an update feed, release or update operation is unsafe."""


def _parse_version(value: str) -> tuple[int, int, int, tuple[tuple[int, Any], ...]]:
    if not isinstance(value, str):
        raise UpdateError("version must be a semantic version string")
    match = _VERSION_RE.fullmatch(value)
    if not match:
        raise UpdateError("only strict semantic versions MAJOR.MINOR.PATCH are supported")
    core = tuple(int(match.group(i)) for i in (1, 2, 3))
    prerelease = match.group(4)
    if prerelease is None:
        suffix: tuple[tuple[int, Any], ...] = ((2, ""),)
    else:
        parts = prerelease.split(".")
        if any(not part or (part.isdigit() and len(part) > 1 and part.startswith("0")) for part in parts):
            raise UpdateError("semantic version prerelease identifiers are invalid")
        suffix = tuple((0, int(part)) if part.isdigit() else (1, part) for part in parts) + ((0, -1),)
    return (*core, suffix)


def _version_is_newer(candidate: str, current: str) -> bool:
    left = _parse_version(candidate)
    right = _parse_version(current)
    # SemVer: a stable version outranks its prereleases; prerelease identifiers
    # compare numeric-to-numeric numerically and alphanumeric lexically.
    if left[:3] != right[:3]:
        return left[:3] > right[:3]
    a, b = left[3], right[3]
    if a == b:
        return False
    for x, y in zip(a, b):
        if x == y:
            continue
        if x[0] != y[0]:
            if x[0] == 2:
                return True
            if y[0] == 2:
                return False
            return x[0] < y[0]
        return x[1] > y[1]
    return len(a) > len(b)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise UpdateError("update feed contains duplicate JSON keys")
        result[key] = value
    return result


def _safe_https_url(value: str, allowed_hosts: frozenset[str]) -> str:
    if not isinstance(value, str) or len(value) > 2048:
        raise UpdateError("update URL is invalid")
    parsed = urllib.parse.urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or parsed.hostname.lower() not in allowed_hosts
    ):
        raise UpdateError("update URL must use HTTPS and an explicitly trusted host")
    return value


def _canonical_feed(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        {"domain": _FEED_DOMAIN, **payload},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _verify_ed25519(payload: bytes, signature_text: str, public_key: bytes | str) -> bool:
    try:
        import base64
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        key_bytes = public_key.encode("utf-8") if isinstance(public_key, str) else public_key
        if not isinstance(key_bytes, bytes):
            return False
        if key_bytes.startswith(b"-----BEGIN"):
            key = serialization.load_pem_public_key(key_bytes)
            if not isinstance(key, Ed25519PublicKey):
                return False
        else:
            key = Ed25519PublicKey.from_public_bytes(key_bytes)
        signature = base64.b64decode(signature_text, validate=True)
        if len(signature) != 64 or base64.b64encode(signature).decode("ascii") != signature_text:
            return False
        key.verify(signature, payload)
        return True
    except Exception:
        return False


@dataclass(frozen=True, slots=True)
class UpdateFeed:
    channel: str
    platform: str
    version: str
    published_at: datetime
    expires_at: datetime
    manifest_url: str
    artifact_url: str
    artifact_path: str
    artifact_sha256: str
    artifact_size: int
    signature: str

    @classmethod
    def parse(
        cls,
        document: bytes,
        *,
        trusted_public_key: bytes | str,
        allowed_hosts: frozenset[str],
        expected_channel: str,
        expected_platform: str,
        now: datetime | None = None,
    ) -> "UpdateFeed":
        if not isinstance(document, bytes) or not document or len(document) > _MAX_FEED_BYTES:
            raise UpdateError("update feed is empty or exceeds the size limit")
        try:
            raw = json.loads(document.decode("utf-8"), object_pairs_hook=_unique_object)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise UpdateError("update feed is not valid UTF-8 JSON") from exc
        fields = {
            "schema", "channel", "platform", "version", "published_at", "expires_at",
            "manifest_url", "artifact_url", "artifact_path", "artifact_sha256",
            "artifact_size", "signature",
        }
        if not isinstance(raw, dict) or set(raw) != fields or raw.get("schema") != _FEED_DOMAIN:
            raise UpdateError("update feed schema or fields are invalid")
        signature = raw["signature"]
        payload = {key: value for key, value in raw.items() if key != "signature"}
        if not isinstance(signature, str) or not _verify_ed25519(
            _canonical_feed(payload), signature, trusted_public_key,
        ):
            raise UpdateError("update feed publisher signature is invalid")
        if raw["channel"] != expected_channel or raw["platform"] != expected_platform:
            raise UpdateError("update feed does not match the configured channel/platform")
        _parse_version(raw["version"])
        try:
            published = datetime.fromisoformat(raw["published_at"].replace("Z", "+00:00"))
            expires = datetime.fromisoformat(raw["expires_at"].replace("Z", "+00:00"))
        except (TypeError, ValueError, AttributeError) as exc:
            raise UpdateError("update feed validity timestamps are invalid") from exc
        if published.tzinfo is None or expires.tzinfo is None:
            raise UpdateError("update feed timestamps must include a timezone")
        published = published.astimezone(timezone.utc)
        expires = expires.astimezone(timezone.utc)
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        current = current.astimezone(timezone.utc)
        if published > current + timedelta(minutes=5) or expires <= current:
            raise UpdateError("update feed is not currently valid")
        if expires <= published or expires - published > timedelta(days=30):
            raise UpdateError("update feed validity window is invalid")
        artifact_path = raw["artifact_path"]
        parts = artifact_path.split("/") if isinstance(artifact_path, str) else []
        if (
            not parts or any(part in {"", ".", ".."} for part in parts)
            or "\\" in artifact_path or PurePosixPath(artifact_path).is_absolute()
            or PureWindowsPath(artifact_path).is_absolute() or bool(PureWindowsPath(artifact_path).drive)
        ):
            raise UpdateError("update artifact path is unsafe")
        if not isinstance(raw["artifact_sha256"], str) or not _SHA256_RE.fullmatch(raw["artifact_sha256"]):
            raise UpdateError("update artifact SHA-256 is invalid")
        size = raw["artifact_size"]
        if type(size) is not int or size <= 0 or size > _DEFAULT_MAX_ARTIFACT_BYTES:
            raise UpdateError("update artifact size is outside the permitted range")
        return cls(
            channel=raw["channel"], platform=raw["platform"], version=raw["version"],
            published_at=published, expires_at=expires,
            manifest_url=_safe_https_url(raw["manifest_url"], allowed_hosts),
            artifact_url=_safe_https_url(raw["artifact_url"], allowed_hosts),
            artifact_path=artifact_path, artifact_sha256=raw["artifact_sha256"],
            artifact_size=size, signature=signature,
        )


@dataclass(slots=True)
class UpdateCandidate:
    version: str
    channel: str
    platform: str
    manifest_path: Path
    artifact_path: Path
    _temporary_directory: tempfile.TemporaryDirectory
    _consumed: bool = False

    def close(self) -> None:
        if not self._consumed:
            self._temporary_directory.cleanup()
            self._consumed = True

    def __enter__(self) -> "UpdateCandidate":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class _SameHostHTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        original = urllib.parse.urlsplit(request.full_url)
        target = urllib.parse.urlsplit(new_url)
        if (
            target.scheme != "https"
            or not target.hostname
            or target.hostname.lower() != (original.hostname or "").lower()
            or target.port != original.port
            or target.username is not None
            or target.password is not None
        ):
            raise UpdateError("update redirect attempted to leave its original trusted HTTPS host")
        return super().redirect_request(request, response, code, message, headers, new_url)


def _default_fetch(url: str, max_bytes: int, timeout: float) -> bytes:
    request = urllib.request.Request(
        url, headers={"User-Agent": "Axyron-Core-Updater/1", "Accept": "application/json, application/octet-stream"},
    )
    opener = urllib.request.build_opener(_SameHostHTTPSRedirectHandler())
    try:
        with opener.open(request, timeout=timeout) as response:
            final = urllib.parse.urlsplit(response.geturl())
            original = urllib.parse.urlsplit(url)
            if final.scheme != "https" or final.hostname != original.hostname:
                raise UpdateError("update server redirected outside the trusted HTTPS host")
            content_length = response.headers.get("Content-Length")
            if content_length and int(content_length) > max_bytes:
                raise UpdateError("update response exceeds the configured size limit")
            data = response.read(max_bytes + 1)
    except UpdateError:
        raise
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise UpdateError("unable to retrieve update data over HTTPS") from exc
    if len(data) > max_bytes:
        raise UpdateError("update response exceeds the configured size limit")
    return data


def _installed_version(root: str | Path, trusted_public_key: bytes | str) -> str:
    requested_root = Path(root).expanduser()
    if requested_root.is_symlink():
        raise UpdateError("managed release root must not be a symlink")
    root_path = requested_root.resolve()
    paths = LifecyclePaths(root_path)
    if paths.releases.is_symlink():
        raise UpdateError("managed releases directory must not be a symlink")
    if not paths.current.is_symlink():
        raise UpdateError("no managed current release is installed")
    current = paths.current.resolve(strict=True)
    if current.parent != paths.releases.resolve() or not current.is_dir():
        raise UpdateError("current release pointer is outside managed releases")
    manifest_path = current / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise UpdateError("installed release manifest is missing or unsafe")
    manifest = read_manifest(manifest_path)
    if not manifest.verify_signature(trusted_public_key):
        raise UpdateError("installed release manifest signature is invalid")
    _parse_version(manifest.version)
    return manifest.version


class UpdateClient:
    """Checks signed release channels and stages platform-specific updates."""

    def __init__(
        self,
        *,
        channel_url: str,
        trusted_public_key: bytes | str,
        allowed_hosts: set[str] | frozenset[str],
        channel: str,
        platform: str,
        timeout_seconds: float = 15.0,
        max_artifact_bytes: int = _DEFAULT_MAX_ARTIFACT_BYTES,
        fetcher: Callable[[str, int, float], bytes] | None = None,
    ) -> None:
        if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool) or not 1 <= timeout_seconds <= 120:
            raise ValueError("timeout_seconds must be between 1 and 120")
        if type(max_artifact_bytes) is not int or not 1 <= max_artifact_bytes <= _DEFAULT_MAX_ARTIFACT_BYTES:
            raise ValueError("max_artifact_bytes is outside the supported range")
        hosts = frozenset(host.lower() for host in allowed_hosts if isinstance(host, str))
        if not hosts or len(hosts) != len(allowed_hosts):
            raise ValueError("at least one valid trusted update host is required")
        self.channel_url = _safe_https_url(channel_url, hosts)
        if not isinstance(channel, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", channel):
            raise ValueError("channel must be a lowercase identifier")
        if not isinstance(platform, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", platform):
            raise ValueError("platform must be a lowercase identifier")
        self.trusted_public_key = trusted_public_key
        self.allowed_hosts = hosts
        self.channel = channel
        self.platform = platform
        self.timeout_seconds = float(timeout_seconds)
        self.max_artifact_bytes = max_artifact_bytes
        self.fetcher = fetcher or _default_fetch

    def check_for_update(self, current_version: str) -> UpdateCandidate | None:
        """Return a verified staged candidate, or None when no newer version exists."""
        _parse_version(current_version)
        feed_bytes = self.fetcher(self.channel_url, _MAX_FEED_BYTES, self.timeout_seconds)
        feed = UpdateFeed.parse(
            feed_bytes,
            trusted_public_key=self.trusted_public_key,
            allowed_hosts=self.allowed_hosts,
            expected_channel=self.channel,
            expected_platform=self.platform,
        )
        if not _version_is_newer(feed.version, current_version):
            return None
        if feed.artifact_size > self.max_artifact_bytes:
            raise UpdateError("update artifact exceeds the configured download limit")
        manifest_bytes = self.fetcher(feed.manifest_url, _MAX_MANIFEST_BYTES, self.timeout_seconds)
        temporary = tempfile.TemporaryDirectory(prefix="axyron-update-")
        try:
            root = Path(temporary.name)
            manifest_path = root / "manifest.json"
            manifest_path.write_bytes(manifest_bytes)
            manifest = read_manifest(manifest_path)
            if manifest.version != feed.version or not manifest.verify_signature(self.trusted_public_key):
                raise UpdateError("release manifest version or publisher signature is invalid")
            declared = [item for item in manifest.artifacts if item.artifact == feed.artifact_path]
            if len(declared) != 1 or declared[0].sha256 != feed.artifact_sha256:
                raise UpdateError("update feed artifact does not match the signed release manifest")
            artifact_bytes = self.fetcher(feed.artifact_url, self.max_artifact_bytes, self.timeout_seconds)
            if len(artifact_bytes) != feed.artifact_size:
                raise UpdateError("downloaded update artifact size differs from signed feed")
            digest = hashlib.sha256(artifact_bytes).hexdigest()
            if digest != feed.artifact_sha256:
                raise UpdateError("downloaded update artifact hash differs from signed feed")
            artifact_path = root.joinpath(*PurePosixPath(feed.artifact_path).parts)
            artifact_path.parent.mkdir(parents=True, exist_ok=True)
            with artifact_path.open("xb") as stream:
                stream.write(artifact_bytes)
                stream.flush()
                os.fsync(stream.fileno())
            if not manifest.verify_sha256(artifact_path):
                raise UpdateError("downloaded update artifact failed release-manifest verification")
            return UpdateCandidate(
                version=feed.version, channel=feed.channel, platform=feed.platform,
                manifest_path=manifest_path, artifact_path=artifact_path,
                _temporary_directory=temporary,
            )
        except Exception:
            temporary.cleanup()
            raise

    def apply_update(
        self,
        candidate: UpdateCandidate,
        *,
        root: str | Path,
        restart_service: Callable[[], None],
        health_check: Callable[[], bool],
    ) -> Path:
        """Apply a staged candidate after explicit caller/admin approval."""
        if not isinstance(candidate, UpdateCandidate) or candidate._consumed:
            raise UpdateError("update candidate is invalid or already consumed")
        try:
            if candidate.channel != self.channel or candidate.platform != self.platform:
                raise UpdateError("update candidate belongs to another channel/platform")
            if not candidate.manifest_path.is_file() or not candidate.artifact_path.is_file():
                raise UpdateError("staged update files are no longer available")
            installed_version = _installed_version(root, self.trusted_public_key)
            if not _version_is_newer(candidate.version, installed_version):
                raise UpdateError("candidate is not newer than the installed release; downgrade refused")
            candidate_manifest = read_manifest(candidate.manifest_path)
            if (
                candidate_manifest.version != candidate.version
                or not candidate_manifest.verify_signature(self.trusted_public_key)
                or not candidate_manifest.verify_sha256(candidate.artifact_path)
            ):
                raise UpdateError("staged candidate failed final publisher-signature or artifact verification")
            return upgrade_release_with_health_check(
                candidate.manifest_path,
                candidate.artifact_path,
                root=root,
                trusted_public_key=self.trusted_public_key,
                restart_service=restart_service,
                health_check=health_check,
            )
        finally:
            candidate.close()
