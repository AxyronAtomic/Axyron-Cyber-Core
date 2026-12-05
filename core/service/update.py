"""Fail-closed release manifest parsing and publisher-signature verification.

This module verifies metadata and artifacts only; it does not download, extract,
or install updates. A trusted Ed25519 public key must be provisioned out of band.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, asdict
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class ReleaseArtifact:
    artifact: str
    sha256: str
    signature: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.artifact, str) or not self.artifact or "\x00" in self.artifact:
            raise ValueError("Artifact path must be a non-empty relative path")
        # Check raw components before pathlib normalization so ./ and repeated
        # separators cannot be silently normalized into an accepted path.
        raw_parts = self.artifact.split("/")
        posix_path = PurePosixPath(self.artifact)
        windows_path = PureWindowsPath(self.artifact)
        if (
            "\\" in self.artifact
            or posix_path.is_absolute()
            or windows_path.is_absolute()
            or bool(windows_path.drive)
            or any(part in {"", ".", ".."} for part in raw_parts)
        ):
            raise ValueError("Artifact path must be a safe relative POSIX path")
        if not isinstance(self.sha256, str) or not _SHA256_RE.fullmatch(self.sha256):
            raise ValueError("Artifact sha256 must be 64 lowercase hexadecimal characters")
        if self.signature is not None and not isinstance(self.signature, str):
            raise ValueError("Artifact signature must be a string or null")


@dataclass(frozen=True)
class ReleaseManifest:
    version: str
    artifacts: tuple[ReleaseArtifact, ...]
    signature: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.version, str) or not self.version.strip() or any(ord(c) < 32 for c in self.version):
            raise ValueError("Release version is required and must not contain control characters")
        if not isinstance(self.artifacts, tuple) or not self.artifacts:
            raise ValueError("Release manifest must contain at least one artifact")
        if any(not isinstance(item, ReleaseArtifact) for item in self.artifacts):
            raise ValueError("Release manifest artifacts must be ReleaseArtifact entries")
        names = [a.artifact for a in self.artifacts]
        if len(names) != len(set(names)):
            raise ValueError("Release manifest contains duplicate artifact paths")
        if self.signature is not None and not isinstance(self.signature, str):
            raise ValueError("Release signature must be a string or null")

    def signing_payload(self) -> bytes:
        """Canonical bytes covered by the publisher's Ed25519 signature."""
        body = {
            "version": self.version,
            "artifacts": [
                {"artifact": a.artifact, "sha256": a.sha256}
                for a in sorted(self.artifacts, key=lambda item: item.artifact)
            ],
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    def verify_signature(self, trusted_public_key: bytes | str) -> bool:
        """Verify publisher authenticity; missing/invalid signatures always fail closed.

        Key input may be a PEM-encoded Ed25519 public key or its 32 raw bytes.
        The manifest signature is canonical base64 over signing_payload().
        """
        if not isinstance(self.signature, str) or not self.signature:
            return False
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            key_bytes = trusted_public_key.encode("utf-8") if isinstance(trusted_public_key, str) else trusted_public_key
            if not isinstance(key_bytes, bytes):
                return False
            if key_bytes.startswith(b"-----BEGIN"):
                key = serialization.load_pem_public_key(key_bytes)
                if not isinstance(key, Ed25519PublicKey):
                    return False
            else:
                key = Ed25519PublicKey.from_public_bytes(key_bytes)
            signature = base64.b64decode(self.signature, validate=True)
            if len(signature) != 64 or base64.b64encode(signature).decode("ascii") != self.signature:
                return False
            key.verify(signature, self.signing_payload())
            return True
        except Exception:
            return False

    def artifact_for_path(self, path: str | Path) -> ReleaseArtifact | None:
        """Resolve one declared relative artifact path against a supplied file path.

        Build manifests use paths relative to dist/ while callers commonly pass
        dist/<declared-path>. Matching is component-wise (never basename-only),
        and ambiguous suffix matches are rejected.
        """
        try:
            candidate_parts = Path(path).parts
        except (TypeError, ValueError):
            return None
        matches = [
            item
            for item in self.artifacts
            if len(PurePosixPath(item.artifact).parts) <= len(candidate_parts)
            and tuple(candidate_parts[-len(PurePosixPath(item.artifact).parts):])
            == PurePosixPath(item.artifact).parts
        ]
        return matches[0] if len(matches) == 1 else None

    def verify_sha256(self, path: str | Path) -> bool:
        """Verify one declared artifact through a no-follow file descriptor."""
        artifact = self.artifact_for_path(path)
        if artifact is None:
            return False
        try:
            candidate = Path(path)
            flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
            if hasattr(os, "O_BINARY"):
                flags |= os.O_BINARY
            fd = os.open(candidate, flags)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    return False
                reparse_attribute = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
                if getattr(info, "st_file_attributes", 0) & reparse_attribute:
                    return False
                digest = hashlib.sha256()
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    for chunk in iter(lambda: stream.read(65536), b""):
                        digest.update(chunk)
                return artifact.sha256 == digest.hexdigest()
            finally:
                os.close(fd)
        except (OSError, TypeError, ValueError):
            return False


def write_manifest(path: str | Path, manifest: ReleaseManifest) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    obj = {
        "version": manifest.version,
        "signature": manifest.signature,
        "artifacts": [asdict(a) for a in manifest.artifacts],
    }
    p.write_text(json.dumps(obj, indent=2, sort_keys=True), encoding="utf-8")
    return p


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Release manifest contains duplicate JSON key: {key}")
        result[key] = value
    return result


def read_manifest(path: str | Path) -> ReleaseManifest:
    """Read a strict JSON manifest and reject ambiguous duplicate object keys."""
    obj: Any = json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    if not isinstance(obj, dict):
        raise ValueError("Release manifest must be a JSON object")

    if "artifacts" in obj:
        if set(obj) - {"version", "signature", "artifacts"}:
            raise ValueError("Release manifest contains unsupported top-level fields")
        raw_artifacts = obj["artifacts"]
        if not isinstance(raw_artifacts, list):
            raise ValueError("Release manifest artifacts must be a list")
        artifacts: list[ReleaseArtifact] = []
        for item in raw_artifacts:
            if not isinstance(item, dict) or set(item) - {"artifact", "sha256", "signature"}:
                raise ValueError("Release manifest contains an invalid artifact entry")
            if "artifact" not in item or "sha256" not in item:
                raise ValueError("Release manifest artifact entry is incomplete")
            artifacts.append(ReleaseArtifact(**item))
        return ReleaseManifest(
            version=obj.get("version"),
            artifacts=tuple(artifacts),
            signature=obj.get("signature"),
        )

    # Legacy single-artifact manifests remain readable, but still require a
    # publisher signature before they can be trusted for an update.
    if set(obj) - {"version", "artifact", "sha256", "artifact_signature", "signature"}:
        raise ValueError("Legacy release manifest contains unsupported fields")
    if not {"version", "artifact", "sha256"}.issubset(obj):
        raise ValueError("Legacy release manifest is incomplete")
    artifact = ReleaseArtifact(
        artifact=obj["artifact"],
        sha256=obj["sha256"],
        signature=obj.get("artifact_signature"),
    )
    return ReleaseManifest(version=obj["version"], artifacts=(artifact,), signature=obj.get("signature"))
