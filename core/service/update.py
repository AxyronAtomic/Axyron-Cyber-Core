"""Fail-closed release manifest parsing and publisher-signature verification.

This module verifies metadata and artifacts only; it does not download, extract,
or install updates. A trusted Ed25519 public key must be provisioned out of band.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass, asdict
from pathlib import Path, PurePosixPath
from typing import Any

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class ReleaseArtifact:
    artifact: str
    sha256: str
    signature: str | None = None

    def __post_init__(self) -> None:
        artifact_path = PurePosixPath(self.artifact)
        if (not self.artifact or "\\\\" in self.artifact or artifact_path.is_absolute() or
                any(part in {"", ".", ".."} for part in artifact_path.parts)):
            raise ValueError("Artifact path must be a safe relative path")
        if not _SHA256_RE.fullmatch(self.sha256):
            raise ValueError("Artifact sha256 must be 64 lowercase hexadecimal characters")


@dataclass(frozen=True)
class ReleaseManifest:
    version: str
    artifacts: tuple[ReleaseArtifact, ...]
    signature: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.version, str) or not self.version.strip():
            raise ValueError("Release version is required")
        if not self.artifacts:
            raise ValueError("Release manifest must contain at least one artifact")
        names = [a.artifact for a in self.artifacts]
        if len(names) != len(set(names)):
            raise ValueError("Release manifest contains duplicate artifact paths")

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
        The manifest signature is standard base64 over signing_payload().
        """
        if not self.signature:
            return False
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            key_bytes = trusted_public_key.encode("utf-8") if isinstance(trusted_public_key, str) else trusted_public_key
            if key_bytes.startswith(b"-----BEGIN"):
                key = serialization.load_pem_public_key(key_bytes)
                if not isinstance(key, Ed25519PublicKey):
                    return False
            else:
                key = Ed25519PublicKey.from_public_bytes(key_bytes)
            signature = base64.b64decode(self.signature, validate=True)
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
        candidate = Path(path)
        candidate_parts = candidate.parts
        matches = [
            item for item in self.artifacts
            if len(PurePosixPath(item.artifact).parts) <= len(candidate_parts)
            and tuple(candidate_parts[-len(PurePosixPath(item.artifact).parts):]) == PurePosixPath(item.artifact).parts
        ]
        return matches[0] if len(matches) == 1 else None

    def verify_sha256(self, path: str | Path) -> bool:
        """Verify the digest for exactly one declared relative artifact path."""
        candidate = Path(path)
        artifact = self.artifact_for_path(candidate)
        if artifact is None or not candidate.is_file() or candidate.is_symlink():
            return False
        h = hashlib.sha256()
        try:
            with candidate.open("rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
        except OSError:
            return False
        return artifact.sha256 == h.hexdigest()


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


def read_manifest(path: str | Path) -> ReleaseManifest:
    obj: Any = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("Release manifest must be a JSON object")
    if "artifacts" in obj:
        raw_artifacts = obj["artifacts"]
        if not isinstance(raw_artifacts, list):
            raise ValueError("Release manifest artifacts must be a list")
        artifacts = tuple(ReleaseArtifact(**item) for item in raw_artifacts)
        return ReleaseManifest(version=obj["version"], artifacts=artifacts, signature=obj.get("signature"))
    # Legacy single-artifact manifests remain readable, but still require a
    # publisher signature before they can be trusted for an update.
    artifact = ReleaseArtifact(
        artifact=obj["artifact"],
        sha256=obj["sha256"],
        signature=obj.get("artifact_signature"),
    )
    return ReleaseManifest(version=obj["version"], artifacts=(artifact,), signature=obj.get("signature"))
