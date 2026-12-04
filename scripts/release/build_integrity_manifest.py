"""Create a signed file-integrity manifest for an installed application tree.

The private key is supplied only by the release operator through the process
environment. The generated public key is provisioned outside the application
tree so an unprivileged service account cannot replace its trust anchor.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import tempfile
import tomllib
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".integrity-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def build(root: Path, manifest_path: Path, public_key_path: Path) -> None:
    private_pem = os.environ.get("AXYRON_INTEGRITY_MANIFEST_PRIVATE_KEY", "")
    if not private_pem:
        raise SystemExit("AXYRON_INTEGRITY_MANIFEST_PRIVATE_KEY is required; refusing unsigned integrity manifest")
    try:
        private_key = serialization.load_pem_private_key(
            private_pem.replace("\\n", "\n").encode("utf-8"), password=None
        )
    except Exception:
        raise SystemExit("Integrity manifest signing key could not be loaded") from None
    if not isinstance(private_key, Ed25519PrivateKey):
        raise SystemExit("Integrity manifest signing key must be Ed25519")

    if root.is_symlink() or not root.is_dir():
        raise SystemExit("Integrity installation root must be a real directory")
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise SystemExit("Integrity installation root must be a real directory")

    files: list[dict[str, str]] = []
    for dirname in ("core", "security", "integrations"):
        directory = root / dirname
        if not directory.is_dir() or directory.is_symlink():
            raise SystemExit(f"Required application directory missing or unsafe: {dirname}")
        for candidate in sorted(directory.rglob("*")):
            if candidate.is_symlink():
                raise SystemExit(f"Symlink in application source tree: {candidate.relative_to(root)}")
            if not candidate.is_file() or "__pycache__" in candidate.parts or candidate.suffix in {".pyc", ".pyo"}:
                continue
            relative = candidate.relative_to(root).as_posix()
            digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
            files.append({"path": relative, "sha256": digest})

    project_file = root / "pyproject.toml"
    if not project_file.is_file() or project_file.is_symlink():
        raise SystemExit("pyproject.toml missing or unsafe in installation root")
    files.append({"path": "pyproject.toml", "sha256": hashlib.sha256(project_file.read_bytes()).hexdigest()})
    files.sort(key=lambda item: item["path"])
    if not files:
        raise SystemExit("No application files found for integrity manifest")

    version = tomllib.loads(project_file.read_text(encoding="utf-8"))["project"]["version"]
    payload = json.dumps(
        {"version": version, "files": files},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    signature = base64.b64encode(private_key.sign(payload)).decode("ascii")
    private_key.public_key().verify(base64.b64decode(signature), payload)

    manifest = json.dumps(
        {"version": version, "files": files, "signature": signature},
        sort_keys=True, indent=2,
    ).encode("utf-8") + b"\n"
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    _atomic_write(manifest_path, manifest, 0o644)
    _atomic_write(public_key_path, public_pem, 0o644)
    print(f"Created signed integrity manifest for {len(files)} files (version {version})")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--public-key", required=True, type=Path)
    args = parser.parse_args()
    build(args.root, args.manifest, args.public_key)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
