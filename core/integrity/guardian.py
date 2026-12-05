"""Signed integrity manifests and fail-closed verification for installed Core files.

The guardian verifies only paths explicitly covered by an independently signed
manifest. It never repairs or deletes files. Callers may run it at startup and
at runtime and route findings to the existing incident/audit pipeline.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Callable

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
# Runtime-inclusive manifests can cover the embedded CPython standard library,
# extension modules and pinned site-packages, not only application source.
_MAX_MANIFEST_BYTES = 32 * 1024 * 1024
_CHUNK_SIZE = 1024 * 1024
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


def _path_has_reparse_component(path: Path) -> bool:
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        if _is_reparse_point(current):
            return True
    return _is_reparse_point(absolute)


def _open_regular_nofollow(path: Path) -> int:
    """Open a regular file without following the final reparse point."""
    if os.name != "nt":
        return os.open(
            path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
        )
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE
    handle = create_file(
        str(path), 0x80000000, 0x00000001 | 0x00000002 | 0x00000004,
        None, 3, 0x00200000, None,
    )
    if handle == wintypes.HANDLE(-1).value:
        error = ctypes.get_last_error()
        raise OSError(error, "CreateFileW with OPEN_REPARSE_POINT failed", str(path))
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY)
    except Exception:
        kernel32.CloseHandle(handle)
        raise


@dataclass(frozen=True)
class IntegrityEntry:
    path: str
    sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.path, str) or not self.path or "\\" in self.path:
            raise ValueError("integrity path must be a non-empty POSIX relative path")
        candidate = PurePosixPath(self.path)
        if candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
            raise ValueError("integrity path must not escape the installation root")
        if not _SHA256.fullmatch(self.sha256):
            raise ValueError("integrity sha256 must be 64 lowercase hexadecimal characters")


@dataclass(frozen=True)
class IntegrityManifest:
    version: str
    entries: tuple[IntegrityEntry, ...]
    signature: str

    def __post_init__(self) -> None:
        if not isinstance(self.version, str) or not self.version.strip():
            raise ValueError("integrity manifest version is required")
        if not self.entries:
            raise ValueError("integrity manifest must cover at least one file")
        paths = [entry.path for entry in self.entries]
        if len(paths) != len(set(paths)):
            raise ValueError("integrity manifest contains duplicate paths")
        if not isinstance(self.signature, str) or not self.signature:
            raise ValueError("integrity manifest signature is required")

    def signing_payload(self) -> bytes:
        body = {
            "version": self.version,
            "files": [
                {"path": entry.path, "sha256": entry.sha256}
                for entry in sorted(self.entries, key=lambda item: item.path)
            ],
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    def verify_signature(self, trusted_public_key: bytes | str) -> bool:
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
            key.verify(base64.b64decode(self.signature, validate=True), self.signing_payload())
            return True
        except Exception:
            return False

    @classmethod
    def read(cls, path: str | Path) -> "IntegrityManifest":
        manifest_path = Path(path)
        if _path_has_reparse_component(manifest_path):
            raise ValueError("integrity manifest path contains a symlink/reparse point")
        fd = _open_regular_nofollow(manifest_path)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & _REPARSE_ATTRIBUTE:
                raise ValueError("integrity manifest must be a regular non-reparse file")
            if info.st_size > _MAX_MANIFEST_BYTES:
                raise ValueError("integrity manifest exceeds size limit")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                payload = stream.read(_MAX_MANIFEST_BYTES + 1)
            if len(payload) > _MAX_MANIFEST_BYTES:
                raise ValueError("integrity manifest exceeds size limit")
        finally:
            os.close(fd)
        raw = json.loads(payload.decode("utf-8"))
        if not isinstance(raw, dict) or not isinstance(raw.get("files"), list):
            raise ValueError("invalid integrity manifest structure")
        entries = tuple(IntegrityEntry(**item) for item in raw["files"])
        return cls(version=raw["version"], entries=entries, signature=raw["signature"])


@dataclass(frozen=True)
class IntegrityFinding:
    path: str
    reason: str
    expected_sha256: str | None = None
    actual_sha256: str | None = None


@dataclass(frozen=True)
class IntegrityReport:
    manifest_version: str
    verified: bool
    findings: tuple[IntegrityFinding, ...]

    @property
    def clean(self) -> bool:
        return self.verified and not self.findings


def _hash_regular_file(path: Path) -> str:
    """Hash without following a final-component symlink."""
    if _path_has_reparse_component(path):
        raise ValueError("SYMLINK_OR_REPARSE_IN_CRITICAL_PATH")
    fd = _open_regular_nofollow(path)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & _REPARSE_ATTRIBUTE:
            raise ValueError("not a regular non-reparse file")
        digest = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as stream:
            for chunk in iter(lambda: stream.read(_CHUNK_SIZE), b""):
                digest.update(chunk)
        return digest.hexdigest()
    finally:
        os.close(fd)


def _hash_beneath_root(root: Path, relative_path: str) -> str:
    """Hash a file without following symlinks in any component on POSIX."""
    parts = PurePosixPath(relative_path).parts
    if os.name == "posix" and os.open in getattr(os, "supports_dir_fd", set()):
        directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        current_fd = os.open(root, directory_flags)
        try:
            for part in parts[:-1]:
                next_fd = os.open(part, directory_flags, dir_fd=current_fd)
                os.close(current_fd)
                current_fd = next_fd
            file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            file_fd = os.open(parts[-1], file_flags, dir_fd=current_fd)
            try:
                info = os.fstat(file_fd)
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError("not a regular file")
                digest = hashlib.sha256()
                with os.fdopen(file_fd, "rb", closefd=False) as stream:
                    for chunk in iter(lambda: stream.read(_CHUNK_SIZE), b""):
                        digest.update(chunk)
                return digest.hexdigest()
            finally:
                os.close(file_fd)
        finally:
            os.close(current_fd)

    # Windows fallback: reject every visible reparse/symlink component and
    # refuse a final-component symlink. Windows native ACL/reparse-point
    # acceptance remains a platform-specific release gate.
    candidate = root.joinpath(*parts)
    cursor = root
    for part in parts:
        cursor = cursor / part
        if _is_reparse_point(cursor):
            raise ValueError("SYMLINK_OR_REPARSE_IN_CRITICAL_PATH")
    return _hash_regular_file(candidate)


def read_trusted_public_key(path: str | Path) -> bytes:
    """Read a pinned Ed25519 public key without following a final symlink."""
    key_path = Path(path).expanduser()
    if _path_has_reparse_component(key_path):
        raise ValueError("integrity trust anchor path contains a symlink/reparse point")
    fd = _open_regular_nofollow(key_path)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & _REPARSE_ATTRIBUTE:
            raise ValueError("integrity trust anchor must be a regular non-reparse file")
        if info.st_size > 16 * 1024:
            raise ValueError("integrity trust anchor exceeds size limit")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            payload = stream.read(16 * 1024 + 1)
        if len(payload) > 16 * 1024:
            raise ValueError("integrity trust anchor exceeds size limit")
        if not payload:
            raise ValueError("integrity trust anchor is empty")
        return payload
    finally:
        os.close(fd)


def verify_integrity(
    manifest: IntegrityManifest,
    *,
    installation_root: str | Path,
    trusted_public_key: bytes | str,
    on_finding: Callable[[IntegrityFinding], None] | None = None,
) -> IntegrityReport:
    """Verify signed manifest and declared files; never mutate installation state."""
    if not manifest.verify_signature(trusted_public_key):
        finding = IntegrityFinding("<manifest>", "SIGNATURE_INVALID")
        if on_finding is not None:
            on_finding(finding)
        return IntegrityReport(manifest.version, False, (finding,))

    requested_root = Path(installation_root).expanduser()
    if _path_has_reparse_component(requested_root) or not requested_root.is_dir():
        finding = IntegrityFinding("<root>", "INSTALLATION_ROOT_INVALID")
        if on_finding is not None:
            on_finding(finding)
        return IntegrityReport(manifest.version, True, (finding,))
    root = requested_root.resolve(strict=True)
    findings: list[IntegrityFinding] = []

    for entry in manifest.entries:
        candidate = root.joinpath(*PurePosixPath(entry.path).parts)
        try:
            relative = candidate.relative_to(root).as_posix()
            actual = _hash_beneath_root(root, relative)
            if actual != entry.sha256:
                findings.append(IntegrityFinding(entry.path, "HASH_MISMATCH", entry.sha256, actual))
        except FileNotFoundError:
            findings.append(IntegrityFinding(entry.path, "CRITICAL_FILE_MISSING", entry.sha256))
        except (OSError, ValueError):
            findings.append(IntegrityFinding(entry.path, "CRITICAL_FILE_UNREADABLE_OR_UNSAFE", entry.sha256))

    if on_finding is not None:
        for finding in findings:
            on_finding(finding)
    return IntegrityReport(manifest.version, True, tuple(findings))


class IntegrityGuardian:
    """Reusable startup/runtime verifier with an externally supplied trust anchor."""

    def __init__(
        self,
        *,
        manifest_path: str | Path,
        installation_root: str | Path,
        trusted_public_key: bytes | str,
        on_finding: Callable[[IntegrityFinding], None] | None = None,
    ) -> None:
        self.manifest_path = Path(manifest_path)
        self.installation_root = Path(installation_root)
        self.trusted_public_key = trusted_public_key
        self.on_finding = on_finding

    def verify(self) -> IntegrityReport:
        manifest = IntegrityManifest.read(self.manifest_path)
        return verify_integrity(
            manifest,
            installation_root=self.installation_root,
            trusted_public_key=self.trusted_public_key,
            on_finding=self.on_finding,
        )

    def verify_startup(self) -> IntegrityReport:
        return self.verify()

    def verify_runtime(self) -> IntegrityReport:
        return self.verify()
