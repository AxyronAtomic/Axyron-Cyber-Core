"""Fail-closed local service configuration loading.

Configuration may only reference local paths and explicit operational knobs.
It must never contain secrets, bearer tokens, credentials, or implicit grants.
"""
from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any


_ALLOWED_KEYS = {
    "state_db",
    "identity_db",
    "audit_db",
    "capability_db",
    "tool_permission_db",
    "arps_db",
    "assessment_outbox_alert_path",
    "host",
    "port",
    "catalog",
    "license_required",
    "license_public_keys_path",
    "integrity_manifest_path",
    "integrity_public_key_path",
    "integrity_installation_root",
}
_SECRET_LIKE_KEYS = {
    "token", "bearer", "password", "secret", "api_key", "apikey",
    "credential", "private_key", "authorization",
}


@dataclass(frozen=True, slots=True)
class LocalServiceConfig:
    host: str = "127.0.0.1"
    port: int = 8765
    state_db: str | None = None
    identity_db: str | None = None
    audit_db: str | None = None
    capability_db: str | None = None
    tool_permission_db: str | None = None
    arps_db: str | None = None
    assessment_outbox_alert_path: str | None = None
    catalog: bool = False
    license_required: bool = False
    license_public_keys_path: str | None = None
    integrity_manifest_path: str | None = None
    integrity_public_key_path: str | None = None
    integrity_installation_root: str | None = None


def _reject_secret_like_keys(data: Any, *, path: str = "$") -> None:
    if isinstance(data, dict):
        for key, value in data.items():
            if isinstance(key, str):
                lowered = key.lower()
                if lowered in _SECRET_LIKE_KEYS or any(s in lowered for s in ("token", "secret", "password", "credential")):
                    raise ValueError(f"secret-like config key is not allowed: {path}.{key}")
            _reject_secret_like_keys(value, path=f"{path}.{key}")
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            _reject_secret_like_keys(item, path=f"{path}[{idx}]")


def _optional_path(value: Any, name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


def _read_config_bytes(path: Path, *, max_bytes: int = 64 * 1024) -> bytes:
    """Read a bounded regular config file without following its final symlink."""
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    if os.name == "posix":
        flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("service config must be a regular file")
        if info.st_size > max_bytes:
            raise ValueError("service config exceeds the 64 KiB size limit")
        chunks = bytearray()
        while len(chunks) <= max_bytes:
            chunk = os.read(fd, min(8192, max_bytes + 1 - len(chunks)))
            if not chunk:
                break
            chunks.extend(chunk)
        if len(chunks) > max_bytes:
            raise ValueError("service config exceeds the 64 KiB size limit")
        return bytes(chunks)
    finally:
        os.close(fd)


def load_local_service_config(path: str | Path) -> LocalServiceConfig:
    config_path = Path(path).expanduser()
    try:
        raw = _read_config_bytes(config_path).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("service config must be valid UTF-8") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid service config JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("service config must be a JSON object")
    _reject_secret_like_keys(data)
    unknown = sorted(set(data.keys()) - _ALLOWED_KEYS)
    if unknown:
        raise ValueError(f"unknown service config keys: {', '.join(unknown)}")
    host = data.get("host", "127.0.0.1")
    if host != "127.0.0.1":
        raise ValueError("service config host must be 127.0.0.1")
    port = data.get("port", 8765)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("service config port must be an integer between 1 and 65535")
    catalog = data.get("catalog", False)
    if not isinstance(catalog, bool):
        raise ValueError("service config catalog must be a boolean")
    license_required = data.get("license_required", False)
    if not isinstance(license_required, bool):
        raise ValueError("service config license_required must be a boolean")
    license_public_keys_path = _optional_path(
        data.get("license_public_keys_path"), "license_public_keys_path"
    )
    integrity_manifest_path = _optional_path(
        data.get("integrity_manifest_path"), "integrity_manifest_path"
    )
    integrity_public_key_path = _optional_path(
        data.get("integrity_public_key_path"), "integrity_public_key_path"
    )
    integrity_installation_root = _optional_path(
        data.get("integrity_installation_root"), "integrity_installation_root"
    )
    integrity_values = (integrity_manifest_path, integrity_public_key_path, integrity_installation_root)
    if any(value is not None for value in integrity_values) and not all(value is not None for value in integrity_values):
        raise ValueError("integrity manifest, public key and installation root must be configured together")
    if license_required and license_public_keys_path is None:
        raise ValueError("license_public_keys_path is required when license_required is true")
    return LocalServiceConfig(
        host=host,
        port=port,
        state_db=_optional_path(data.get("state_db"), "state_db"),
        identity_db=_optional_path(data.get("identity_db"), "identity_db"),
        audit_db=_optional_path(data.get("audit_db"), "audit_db"),
        capability_db=_optional_path(data.get("capability_db"), "capability_db"),
        tool_permission_db=_optional_path(data.get("tool_permission_db"), "tool_permission_db"),
        arps_db=_optional_path(data.get("arps_db"), "arps_db"),
        assessment_outbox_alert_path=_optional_path(
            data.get("assessment_outbox_alert_path"), "assessment_outbox_alert_path"
        ),
        catalog=catalog,
        license_required=license_required,
        license_public_keys_path=license_public_keys_path,
        integrity_manifest_path=integrity_manifest_path,
        integrity_public_key_path=integrity_public_key_path,
        integrity_installation_root=integrity_installation_root,
    )
