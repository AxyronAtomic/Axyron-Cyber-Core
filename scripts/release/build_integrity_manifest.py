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
import stat
import tempfile
import tomllib
from pathlib import Path

_REPARSE_ATTRIBUTE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def _is_reparse_point(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    junction_check = getattr(path, "is_junction", None)
    return (
        stat.S_ISLNK(info.st_mode)
        or bool(getattr(info, "st_file_attributes", 0) & _REPARSE_ATTRIBUTE)
        or bool(junction_check and junction_check())
    )


from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _reject_reparse_chain(path: Path) -> None:
    absolute = Path(os.path.abspath(path))
    for item in reversed((absolute, *absolute.parents)):
        if _is_reparse_point(item):
            raise SystemExit(f"Refusing symlink or reparse point in release output path: {item}")


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    path = Path(os.path.abspath(path))
    _reject_reparse_chain(path.parent)
    path.parent.mkdir(parents=True, exist_ok=True)
    _reject_reparse_chain(path.parent)
    if path.exists() or path.is_symlink():
        _reject_reparse_chain(path)
        if not path.is_file():
            raise SystemExit(f"Release output must be a regular file: {path}")
    fd, temporary = tempfile.mkstemp(prefix=".integrity-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
        # Directory fsync is available on POSIX; Windows does not expose
        # an equivalent portable directory handle through os.open().
        if os.name == "posix":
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


def _hash_file(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SystemExit(f"Integrity input is not a regular file: {path}")
        digest = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    finally:
        os.close(fd)


def build(
    root: Path,
    manifest_path: Path,
    public_key_path: Path,
    *,
    version_override: str | None = None,
    include_paths: tuple[str, ...] = ("core", "security", "integrations", "pyproject.toml"),
) -> None:
    private_pem = os.environ.get("AXYRON_RELEASE_MANIFEST_PRIVATE_KEY", "")
    if not private_pem:
        raise SystemExit("AXYRON_RELEASE_MANIFEST_PRIVATE_KEY is required; refusing unsigned integrity manifest")
    try:
        private_key = serialization.load_pem_private_key(
            private_pem.replace("\\n", "\n").encode("utf-8"), password=None
        )
    except Exception:
        raise SystemExit("Integrity manifest signing key could not be loaded") from None
    if not isinstance(private_key, Ed25519PrivateKey):
        raise SystemExit("Integrity manifest signing key must be Ed25519")

    if _is_reparse_point(root) or not root.is_dir():
        raise SystemExit("Integrity installation root must be a real directory")
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise SystemExit("Integrity installation root must be a real directory")

    manifest_path = Path(os.path.abspath(manifest_path))
    public_key_path = Path(os.path.abspath(public_key_path))
    if os.path.normcase(str(manifest_path)) == os.path.normcase(str(public_key_path)):
        raise SystemExit("Manifest and public key must use separate output files")
    _reject_reparse_chain(manifest_path.parent)
    _reject_reparse_chain(public_key_path.parent)

    files: list[dict[str, str]] = []
    seen: set[str] = set()
    for relative_input in include_paths:
        relative_path = Path(relative_input)
        if relative_path.is_absolute() or not relative_input or any(part in {"", ".", ".."} for part in relative_path.parts):
            raise SystemExit(f"Unsafe integrity include path: {relative_input}")
        target = root.joinpath(*relative_path.parts)
        if _is_reparse_point(target):
            raise SystemExit(f"Symlink in application source tree: {relative_input}")
        if target.is_file():
            candidates = [target]
        elif target.is_dir():
            candidates = sorted(target.rglob("*"))
        else:
            raise SystemExit(f"Required integrity path missing: {relative_input}")
        for candidate in candidates:
            if _is_reparse_point(candidate):
                raise SystemExit(f"Symlink in application source tree: {candidate.relative_to(root)}")
            if not candidate.is_file() or "__pycache__" in candidate.parts or candidate.suffix in {".pyc", ".pyo"}:
                continue
            relative = candidate.relative_to(root).as_posix()
            if relative in seen:
                continue
            seen.add(relative)
            files.append({"path": relative, "sha256": _hash_file(candidate)})

    if not files:
        raise SystemExit("No application files found for integrity manifest")

    # IntegrityManifest.signing_payload() canonicalizes entries by path.
    # Sign the exact same ordering so every platform verifies the same bytes.
    files.sort(key=lambda item: item["path"])

    project_file = root / "pyproject.toml"
    if version_override is not None:
        version = version_override.strip()
        if not version or len(version) > 128:
            raise SystemExit("Explicit integrity manifest version is invalid")
    else:
        if not project_file.is_file() or project_file.is_symlink():
            raise SystemExit("pyproject.toml missing or unsafe; pass --version for staged installed trees")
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
    parser.add_argument("--version", help="Explicit release version for staged site-packages trees")
    parser.add_argument("--include", action="append", dest="includes", help="Relative file or directory to cover; repeat as needed. Defaults to core, security, integrations and pyproject.toml.")
    args = parser.parse_args()
    includes = tuple(args.includes) if args.includes else ("core", "security", "integrations", "pyproject.toml")
    build(args.root, args.manifest, args.public_key, version_override=args.version, include_paths=includes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
