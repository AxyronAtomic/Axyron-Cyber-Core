"""Private artifact storage and safe project workspace materialisation.

Artifacts are never served from a user-controlled path. Database rows carry a
tenant id; the storage key is generated server-side and resolved under the
configured private root. Archives uploaded by the CLI are validated before
extraction (no links, devices, absolute paths, traversal, or oversized trees).
"""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import secrets
import shutil
import stat
import tarfile
import time
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, BinaryIO, Callable, Mapping

from core.server.db import Database
from core.server.security import b64url_decode, b64url_encode, redact_text

if TYPE_CHECKING:
    from core.server.config import ServerSettings


class StorageError(ValueError):
    """An artifact or archive violated storage policy."""


@dataclass(frozen=True, slots=True)
class StoredArtifact:
    storage_key: str
    size_bytes: int
    sha256: str


@dataclass(frozen=True, slots=True)
class ArchiveLimits:
    max_files: int = 20_000
    max_total_bytes: int = 256 * 1024 * 1024
    max_file_bytes: int = 64 * 1024 * 1024
    max_depth: int = 32


_ALLOWED_PLATFORMS = {"linux", "windows", "macos", "termux", "other"}


class ArtifactStore:
    BACKENDS = {"filesystem", "database"}

    def __init__(self, root: str | Path, *, secret: bytes | None = None,
                 database: Database | None = None, backend: str = "filesystem") -> None:
        if backend not in self.BACKENDS:
            raise ValueError("artifact backend must be filesystem or database")
        if backend == "database" and database is None:
            raise ValueError("database artifact backend requires a Database instance")
        self.backend = backend
        self._database = database
        self.root = Path(root).expanduser()
        self.root.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(self.root, 0o700)
        self._secret = secret

    # -- paths ----------------------------------------------------------
    @staticmethod
    def _tenant_digest(tenant_id: str) -> str:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise StorageError("tenant id is required")
        return hashlib.sha256(tenant_id.encode("utf-8")).hexdigest()

    def _tenant_dir(self, tenant_id: str) -> Path:
        digest = self._tenant_digest(tenant_id)[:16]
        path = self.root / "tenants" / digest
        path.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(path, 0o700)
        return path

    def workspace_root(self) -> Path:
        path = self.root / "workspaces"
        path.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(path, 0o700)
        return path

    def _object_path(self, tenant_id: str, storage_key: str) -> Path:
        if not isinstance(storage_key, str) or not storage_key:
            raise StorageError("storage key is required")
        if "/" in storage_key or "\\" in storage_key or storage_key.startswith("."):
            raise StorageError("invalid storage key")
        tenant_dir = self._tenant_dir(tenant_id)
        candidate = (tenant_dir / "objects" / storage_key).resolve()
        expected = (tenant_dir / "objects").resolve()
        if expected not in candidate.parents:
            raise StorageError("storage key escapes the tenant root")
        return candidate

    # -- write / read ---------------------------------------------------
    @staticmethod
    def _valid_key(storage_key: str) -> str:
        if not isinstance(storage_key, str) or not storage_key:
            raise StorageError("storage key is required")
        if "/" in storage_key or "\\" in storage_key or storage_key.startswith("."):
            raise StorageError("invalid storage key")
        return storage_key

    def save_stream(self, tenant_id: str, stream: BinaryIO, *, max_bytes: int) -> StoredArtifact:
        if not isinstance(max_bytes, int) or max_bytes < 1:
            raise ValueError("max_bytes must be positive")
        if self.backend == "database":
            return self._save_stream_database(tenant_id, stream, max_bytes=max_bytes)
        objects = self._tenant_dir(tenant_id) / "objects"
        objects.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(objects, 0o700)
        storage_key = secrets.token_hex(24)
        path = objects / storage_key
        digest = hashlib.sha256()
        size = 0
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > max_bytes:
                        raise StorageError("artifact exceeds the configured size limit")
                    digest.update(chunk)
                    handle.write(chunk)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return StoredArtifact(storage_key, size, digest.hexdigest())

    def _save_stream_database(self, tenant_id: str, stream: BinaryIO,
                              *, max_bytes: int) -> StoredArtifact:
        if self._database is None:  # pragma: no cover - guarded by __init__
            raise StorageError("database artifact backend is not configured")
        tenant_digest = self._tenant_digest(tenant_id)
        digest = hashlib.sha256()
        chunks: list[bytes] = []
        size = 0
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > max_bytes:
                raise StorageError("artifact exceeds the configured size limit")
            digest.update(chunk)
            chunks.append(chunk)
        storage_key = secrets.token_hex(24)
        data = b"".join(chunks)
        created_at = datetime.now(timezone.utc).isoformat()
        self._database.execute(
            """INSERT INTO artifact_objects(storage_key,tenant_digest,size_bytes,sha256,data,created_at)
               VALUES(?,?,?,?,?,?)""",
            (storage_key, tenant_digest, size, digest.hexdigest(), data, created_at),
        )
        return StoredArtifact(storage_key, size, digest.hexdigest())

    def save_bytes(self, tenant_id: str, data: bytes, *, max_bytes: int) -> StoredArtifact:
        return self.save_stream(tenant_id, io.BytesIO(data), max_bytes=max_bytes)

    def _read_database_row(self, tenant_id: str, storage_key: str) -> Mapping[str, object]:
        if self._database is None:  # pragma: no cover - guarded by __init__
            raise StorageError("database artifact backend is not configured")
        key = self._valid_key(storage_key)
        tenant_digest = self._tenant_digest(tenant_id)
        row = self._database.query_one(
            """SELECT size_bytes,data FROM artifact_objects
               WHERE storage_key=? AND tenant_digest=?""",
            (key, tenant_digest),
        )
        if row is None:
            raise StorageError("artifact object is missing")
        return row

    def read_bytes(self, tenant_id: str, storage_key: str, *, max_bytes: int) -> bytes:
        if self.backend == "database":
            row = self._read_database_row(tenant_id, storage_key)
            if int(row["size_bytes"]) > max_bytes:
                raise StorageError("artifact exceeds the configured size limit")
            raw = row["data"]
            if isinstance(raw, memoryview):
                return raw.tobytes()
            if isinstance(raw, bytearray):
                return bytes(raw)
            return bytes(raw)  # type: ignore[arg-type]
        path = self._object_path(tenant_id, storage_key)
        if not path.is_file():
            raise StorageError("artifact object is missing")
        if path.stat().st_size > max_bytes:
            raise StorageError("artifact exceeds the configured size limit")
        return path.read_bytes()

    def open_for_read(self, tenant_id: str, storage_key: str) -> BinaryIO:
        if self.backend == "database":
            row = self._read_database_row(tenant_id, storage_key)
            raw = row["data"]
            if isinstance(raw, memoryview):
                raw = raw.tobytes()
            return io.BytesIO(bytes(raw))  # type: ignore[arg-type]
        path = self._object_path(tenant_id, storage_key)
        if not path.is_file():
            raise StorageError("artifact object is missing")
        return path.open("rb")

    def delete(self, tenant_id: str, storage_key: str) -> None:
        if self.backend == "database":
            if self._database is None:  # pragma: no cover - guarded by __init__
                raise StorageError("database artifact backend is not configured")
            self._database.execute(
                "DELETE FROM artifact_objects WHERE storage_key=? AND tenant_digest=?",
                (self._valid_key(storage_key), self._tenant_digest(tenant_id)),
            )
            return
        self._object_path(tenant_id, storage_key).unlink(missing_ok=True)

    def check_ready(self) -> str | None:
        """Return a readiness reason when local workspaces or object storage fail."""
        try:
            if not os.access(self.root, os.W_OK):
                return "artifact-storage-unwritable"
        except OSError:
            return "artifact-storage-unwritable"
        if self.backend == "database":
            if self._database is None:  # pragma: no cover - guarded by __init__
                return "artifact-storage-unavailable"
            try:
                self._database.query_all("SELECT storage_key FROM artifact_objects LIMIT 1")
            except Exception:  # noqa: BLE001 - readiness must never raise
                return "artifact-storage-unavailable"
        return None

    # -- workspaces -----------------------------------------------------
    def create_workspace(self, job_id: str) -> Path:
        if not isinstance(job_id, str) or not job_id or "/" in job_id or "\\" in job_id:
            raise StorageError("invalid job id")
        workspace = self.workspace_root() / job_id
        if workspace.exists():
            shutil.rmtree(workspace, ignore_errors=True)
        workspace.mkdir(parents=True)
        if os.name == "posix":
            os.chmod(workspace, 0o700)
        return workspace

    def remove_workspace(self, workspace: Path) -> None:
        root = self.workspace_root().resolve()
        candidate = Path(workspace).resolve()
        if root not in candidate.parents:
            raise StorageError("workspace is outside the private workspace root")
        shutil.rmtree(candidate, ignore_errors=True)

    def extract_archive(self, tenant_id: str, storage_key: str, destination: Path,
                        *, max_bytes: int, limits: ArchiveLimits | None = None) -> Path:
        """Materialise an uploaded tar.gz/zip with strict traversal controls."""
        limits = limits or ArchiveLimits(max_total_bytes=max_bytes)
        destination = Path(destination)
        destination.mkdir(parents=True, exist_ok=True)
        if self.backend == "database":
            data = self.read_bytes(tenant_id, storage_key, max_bytes=max_bytes)
            stream = io.BytesIO(data)
            try:
                if zipfile.is_zipfile(stream):
                    stream.seek(0)
                    with zipfile.ZipFile(stream) as archive:
                        return self._extract_zip(archive, destination, limits)
                stream.seek(0)
                with tarfile.open(fileobj=stream, mode="r:gz") as archive:
                    return self._extract_tar(archive, destination, limits)
            except tarfile.TarError as exc:
                raise StorageError("unsupported or corrupt project archive") from exc
        path = self._object_path(tenant_id, storage_key)
        if not path.is_file():
            raise StorageError("uploaded archive is missing")
        if path.stat().st_size > max_bytes:
            raise StorageError("archive exceeds the configured size limit")
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                return self._extract_zip(archive, destination, limits)
        try:
            with tarfile.open(path, mode="r:gz") as archive:
                return self._extract_tar(archive, destination, limits)
        except tarfile.TarError as exc:
            raise StorageError("unsupported or corrupt project archive") from exc

    def _extract_zip(self, archive: zipfile.ZipFile, destination: Path, limits: ArchiveLimits) -> Path:
        total = 0
        count = 0
        roots: set[str] = set()
        for info in archive.infolist():
            name = info.filename
            self._validate_name(name, limits)
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise StorageError("symbolic links are not allowed in uploads")
            if info.is_dir():
                target = self._target(destination, name)
                target.mkdir(parents=True, exist_ok=True)
                continue
            if info.file_size > limits.max_file_bytes:
                raise StorageError("archive member exceeds the per-file limit")
            count += 1
            total += info.file_size
            if count > limits.max_files or total > limits.max_total_bytes:
                raise StorageError("archive tree exceeds the configured limits")
            target = self._target(destination, name)
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as source, target.open("wb") as sink:
                shutil.copyfileobj(source, sink, length=1024 * 1024)
            roots.add(PurePosixPath(name).parts[0])
        return self._select_root(destination, roots)

    def _extract_tar(self, archive: tarfile.TarFile, destination: Path, limits: ArchiveLimits) -> Path:
        total = 0
        count = 0
        roots: set[str] = set()
        members = archive.getmembers()
        for member in members:
            self._validate_name(member.name, limits)
            if member.issym() or member.islnk():
                raise StorageError("links are not allowed in uploads")
            if member.isdev() or not (member.isfile() or member.isdir()):
                raise StorageError("unsupported archive member type")
            if member.isdir():
                self._target(destination, member.name).mkdir(parents=True, exist_ok=True)
                continue
            if member.size > limits.max_file_bytes:
                raise StorageError("archive member exceeds the per-file limit")
            count += 1
            total += member.size
            if count > limits.max_files or total > limits.max_total_bytes:
                raise StorageError("archive tree exceeds the configured limits")
            target = self._target(destination, member.name)
            target.parent.mkdir(parents=True, exist_ok=True)
            source = archive.extractfile(member)
            if source is None:
                raise StorageError("archive member could not be read")
            with source, target.open("wb") as sink:
                shutil.copyfileobj(source, sink, length=1024 * 1024)
            roots.add(PurePosixPath(member.name).parts[0])
        return self._select_root(destination, roots)

    @staticmethod
    def _validate_name(name: str, limits: ArchiveLimits) -> None:
        if not isinstance(name, str) or not name or "\x00" in name:
            raise StorageError("archive contains an invalid member name")
        pure = PurePosixPath(name.replace("\\", "/"))
        if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
            raise StorageError("archive contains a traversal or absolute path")
        if len(pure.parts) > limits.max_depth:
            raise StorageError("archive member is nested too deeply")
        if pure.parts[0].startswith("."):
            raise StorageError("archive contains a hidden control path")

    @staticmethod
    def _target(destination: Path, name: str) -> Path:
        candidate = (destination / PurePosixPath(name.replace("\\", "/"))).resolve()
        root = destination.resolve()
        if root != candidate and root not in candidate.parents:
            raise StorageError("archive member escapes the workspace")
        return candidate

    @staticmethod
    def _select_root(destination: Path, roots: set[str]) -> Path:
        if len(roots) == 1:
            candidate = destination / next(iter(roots))
            if candidate.is_dir():
                return candidate
        return destination


def artifact_store_for(settings: "ServerSettings", database: Database) -> ArtifactStore:
    """Build the artifact store selected by ``AXYRON_SERVER_ARTIFACT_BACKEND``."""
    return ArtifactStore(
        settings.artifact_root,
        secret=settings.secret_key,
        database=database if settings.artifact_backend == "database" else None,
        backend=settings.artifact_backend,
    )


class DownloadCapability:
    """Short-lived, single-artifact download capability for browsers/CLI."""

    def __init__(self, secret: bytes) -> None:
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError("download capability secret must be at least 32 bytes")
        self._secret = secret

    def issue(self, *, tenant_id: str, artifact_id: str, ttl_seconds: int = 300, now: int | None = None) -> str:
        if not 30 <= ttl_seconds <= 3600:
            raise ValueError("download TTL must be between 30 and 3600 seconds")
        current = int(time.time()) if now is None else int(now)
        payload = b64url_encode(json.dumps({
            "v": 1, "tid": tenant_id, "aid": artifact_id, "exp": current + ttl_seconds,
        }, sort_keys=True, separators=(",", ":")).encode())
        signature = b64url_encode(hmac.new(self._secret, payload.encode("ascii"), hashlib.sha256).digest())
        return f"dl1.{payload}.{signature}"

    def verify(self, token: str, *, now: int | None = None) -> tuple[str, str]:
        if not isinstance(token, str) or not token.startswith("dl1."):
            raise StorageError("invalid download token")
        parts = token.split(".")
        if len(parts) != 3:
            raise StorageError("invalid download token")
        expected = hmac.new(self._secret, parts[1].encode("ascii"), hashlib.sha256).digest()
        try:
            supplied = b64url_decode(parts[2])
            payload = json.loads(b64url_decode(parts[1]))
        except Exception:
            raise StorageError("invalid download token") from None
        if not hmac.compare_digest(supplied, expected):
            raise StorageError("invalid download token")
        current = int(time.time()) if now is None else int(now)
        if not isinstance(payload, dict) or payload.get("v") != 1:
            raise StorageError("invalid download token")
        tenant_id = payload.get("tid"); artifact_id = payload.get("aid")
        expires = payload.get("exp")
        if not isinstance(tenant_id, str) or not isinstance(artifact_id, str):
            raise StorageError("invalid download token")
        if not isinstance(expires, int) or isinstance(expires, bool) or current >= expires:
            raise StorageError("download token expired")
        return tenant_id, artifact_id


def safe_filename(value: str, *, fallback: str = "artifact.bin") -> str:
    if not isinstance(value, str) or not value.strip():
        return fallback
    cleaned = "".join(ch for ch in value.strip() if ch.isalnum() or ch in "._- ")
    cleaned = cleaned.strip(" .")
    return cleaned[:120] or fallback


def valid_platform(value: str) -> bool:
    return isinstance(value, str) and value.lower() in _ALLOWED_PLATFORMS
