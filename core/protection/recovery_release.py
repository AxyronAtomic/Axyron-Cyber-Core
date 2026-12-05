"""Authenticated release metadata for deterministic ARPS file restoration.

This module verifies release metadata and staged artifact bytes only. It does
not mutate an installation; filesystem restoration belongs to a separately
reviewed executor.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from core.integrity.guardian import IntegrityManifest

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_RELEASE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
_MAX_DOCUMENT_BYTES = 8 * 1024 * 1024
_MAX_FILES = 100_000
_MAX_FILE_SIZE = 512 * 1024 * 1024
_ALLOWED_MODES = frozenset({0o644, 0o755})


class RecoveryReleaseManifestError(ValueError):
    """Raised when release metadata or staged bytes are not trustworthy."""


@dataclass(frozen=True, slots=True)
class RecoveryReleaseFile:
    path: str
    sha256: str
    size: int
    mode: int

    def __post_init__(self) -> None:
        if not isinstance(self.path, str) or not self.path or "\\" in self.path:
            raise RecoveryReleaseManifestError("release path must be a non-empty POSIX relative path")
        candidate = PurePosixPath(self.path)
        if candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
            raise RecoveryReleaseManifestError("release path must not escape the installation root")
        if candidate.parts[0] == ".axyron-quarantine":
            raise RecoveryReleaseManifestError("release cannot claim the reserved quarantine namespace")
        if not isinstance(self.sha256, str) or not _SHA256.fullmatch(self.sha256):
            raise RecoveryReleaseManifestError("release file sha256 must be 64 lowercase hexadecimal characters")
        if type(self.size) is not int or not 0 <= self.size <= _MAX_FILE_SIZE:
            raise RecoveryReleaseManifestError("release file size is outside the permitted range")
        if type(self.mode) is not int or self.mode not in _ALLOWED_MODES:
            raise RecoveryReleaseManifestError("release file mode must be exactly 0644 or 0755")


@dataclass(frozen=True, slots=True)
class RecoveryReleaseManifest:
    schema: str
    key_id: str
    release_id: str
    version: str
    integrity_manifest_sha256: str
    issued_at: datetime
    expires_at: datetime | None
    files: tuple[RecoveryReleaseFile, ...]
    signature: str

    def __post_init__(self) -> None:
        if self.schema != "axyron-recovery-release-v1":
            raise RecoveryReleaseManifestError("unsupported release manifest schema")
        if not isinstance(self.key_id, str) or not _RELEASE_ID.fullmatch(self.key_id):
            raise RecoveryReleaseManifestError("release signing key_id is invalid")
        if not isinstance(self.release_id, str) or not _RELEASE_ID.fullmatch(self.release_id):
            raise RecoveryReleaseManifestError("release_id is invalid")
        if not isinstance(self.version, str) or not self.version.strip() or len(self.version) > 128:
            raise RecoveryReleaseManifestError("release version is invalid")
        if not isinstance(self.integrity_manifest_sha256, str) or not _SHA256.fullmatch(self.integrity_manifest_sha256):
            raise RecoveryReleaseManifestError("integrity manifest binding is invalid")
        if not isinstance(self.issued_at, datetime) or self.issued_at.tzinfo is None:
            raise RecoveryReleaseManifestError("issued_at must be timezone-aware")
        if self.expires_at is not None:
            if not isinstance(self.expires_at, datetime) or self.expires_at.tzinfo is None:
                raise RecoveryReleaseManifestError("expires_at must be timezone-aware")
            if self.expires_at <= self.issued_at:
                raise RecoveryReleaseManifestError("release expiry must follow issue time")
        if not self.files or len(self.files) > _MAX_FILES:
            raise RecoveryReleaseManifestError("release manifest file count is invalid")
        paths = [entry.path for entry in self.files]
        if len(paths) != len(set(paths)):
            raise RecoveryReleaseManifestError("release manifest contains duplicate paths")
        if not isinstance(self.signature, str) or not self.signature:
            raise RecoveryReleaseManifestError("release signature is required")

    def signing_payload(self) -> bytes:
        body = {
            "schema": self.schema,
            "key_id": self.key_id,
            "release_id": self.release_id,
            "version": self.version,
            "integrity_manifest_sha256": self.integrity_manifest_sha256,
            "issued_at": self.issued_at.astimezone(timezone.utc).isoformat(),
            "expires_at": self.expires_at.astimezone(timezone.utc).isoformat() if self.expires_at else None,
            "files": [
                {"path": item.path, "sha256": item.sha256, "size": item.size, "mode": item.mode}
                for item in sorted(self.files, key=lambda item: item.path)
            ],
        }
        return json.dumps(
            body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
        ).encode("utf-8")

    def verify_signature(
        self,
        trusted_public_key: bytes | str,
        *,
        expected_key_id: str,
        now: datetime | None = None,
    ) -> bool:
        """Verify a dedicated release key, its key id, signature and validity window."""
        if expected_key_id != self.key_id:
            return False
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            return False
        current = current.astimezone(timezone.utc)
        issued = self.issued_at.astimezone(timezone.utc)
        if current < issued or (self.expires_at and current >= self.expires_at.astimezone(timezone.utc)):
            return False
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            raw = trusted_public_key.encode("utf-8") if isinstance(trusted_public_key, str) else trusted_public_key
            if raw.startswith(b"-----BEGIN"):
                key = serialization.load_pem_public_key(raw)
                if not isinstance(key, Ed25519PublicKey):
                    return False
            else:
                key = Ed25519PublicKey.from_public_bytes(raw)
            signature = base64.b64decode(self.signature, validate=True)
            if len(signature) != 64 or base64.b64encode(signature).decode("ascii") != self.signature:
                return False
            key.verify(signature, self.signing_payload())
            return True
        except Exception:
            return False

    @property
    def release_digest(self) -> str:
        """Digest of the canonical signed release, including its signature."""
        return hashlib.sha256(
            self.signing_payload() + b"." + self.signature.encode("ascii")
        ).hexdigest()

    def verify_integrity_binding(self, manifest: IntegrityManifest) -> bool:
        if not isinstance(manifest, IntegrityManifest):
            return False
        digest = hashlib.sha256(manifest.signing_payload()).hexdigest()
        if digest != self.integrity_manifest_sha256:
            return False
        expected = {entry.path: entry.sha256 for entry in manifest.entries}
        supplied = {entry.path: entry.sha256 for entry in self.files}
        return all(supplied.get(path) == digest for path, digest in expected.items()) and set(supplied) == set(expected)

    @classmethod
    def parse(cls, document: str | bytes) -> "RecoveryReleaseManifest":
        if not isinstance(document, (str, bytes)):
            raise TypeError("release manifest must be UTF-8 JSON text or bytes")
        raw_bytes = document.encode("utf-8") if isinstance(document, str) else document
        if not raw_bytes or len(raw_bytes) > _MAX_DOCUMENT_BYTES:
            raise RecoveryReleaseManifestError("release manifest is empty or exceeds its size limit")

        def reject_duplicates(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise RecoveryReleaseManifestError("release manifest contains duplicate JSON keys")
                result[key] = value
            return result

        try:
            raw = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=reject_duplicates)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise RecoveryReleaseManifestError("release manifest is not valid UTF-8 JSON") from None
        expected_fields = {
            "schema", "key_id", "release_id", "version", "integrity_manifest_sha256",
            "issued_at", "expires_at", "files", "signature",
        }
        if not isinstance(raw, dict) or set(raw) != expected_fields:
            raise RecoveryReleaseManifestError("release manifest fields do not match the strict schema")
        if not isinstance(raw["files"], list) or len(raw["files"]) > _MAX_FILES:
            raise RecoveryReleaseManifestError("release file list is invalid")
        entries = []
        for item in raw["files"]:
            if not isinstance(item, dict) or set(item) != {"path", "sha256", "size", "mode"}:
                raise RecoveryReleaseManifestError("release file entry fields do not match the strict schema")
            entries.append(RecoveryReleaseFile(**item))
        try:
            issued = datetime.fromisoformat(raw["issued_at"].replace("Z", "+00:00"))
            expires = (
                datetime.fromisoformat(raw["expires_at"].replace("Z", "+00:00"))
                if raw["expires_at"] is not None else None
            )
        except (AttributeError, TypeError, ValueError):
            raise RecoveryReleaseManifestError("release validity timestamps are malformed") from None
        return cls(
            schema=raw["schema"], key_id=raw["key_id"], release_id=raw["release_id"],
            version=raw["version"], integrity_manifest_sha256=raw["integrity_manifest_sha256"],
            issued_at=issued, expires_at=expires, files=tuple(entries), signature=raw["signature"],
        )


def verify_staged_release_file(source_root: str | Path, entry: RecoveryReleaseFile) -> None:
    """Verify one staged artifact using descriptor-relative no-follow opens (POSIX only)."""
    if os.name != "posix" or os.open not in getattr(os, "supports_dir_fd", set()):
        raise RecoveryReleaseManifestError("safe staged-file verification is currently POSIX-only")
    root = Path(source_root)
    if not root.is_absolute() or ".." in root.parts or os.path.normpath(str(root)) != str(root):
        raise RecoveryReleaseManifestError("staging root must be absolute and normalized")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    current_fd = os.open("/", directory_flags)
    try:
        for part in root.parts[1:]:
            next_fd = os.open(part, directory_flags, dir_fd=current_fd)
            os.close(current_fd)
            current_fd = next_fd
        parts = PurePosixPath(entry.path).parts
        for part in parts[:-1]:
            next_fd = os.open(part, directory_flags, dir_fd=current_fd)
            os.close(current_fd)
            current_fd = next_fd
        file_fd = os.open(
            parts[-1], os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
            dir_fd=current_fd,
        )
        try:
            info = os.fstat(file_fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise RecoveryReleaseManifestError("staged artifact must be a regular file without hard links")
            if info.st_size != entry.size:
                raise RecoveryReleaseManifestError("staged artifact size differs from signed release metadata")
            digest = hashlib.sha256()
            while True:
                chunk = os.read(file_fd, 1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
            if digest.hexdigest() != entry.sha256:
                raise RecoveryReleaseManifestError("staged artifact digest differs from signed release metadata")
        finally:
            os.close(file_fd)
    except OSError as exc:
        raise RecoveryReleaseManifestError("staged artifact path could not be opened safely") from exc
    finally:
        os.close(current_fd)
