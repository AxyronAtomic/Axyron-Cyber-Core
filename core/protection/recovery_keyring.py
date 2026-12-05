"""Root-signed recovery keyring verification and local anti-rollback cache.

The root public key must be provisioned out-of-band by a trusted installer or
administrator. The SQLite version cache detects ordinary rollback, but is not
a hardware monotonic counter and cannot resist a privileged local attacker.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Mapping

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from core.protection.recovery_authority import (
    RecoveryTrustedKey,
)


class RecoveryKeyringError(ValueError):
    """Raised when a root-signed recovery keyring cannot be trusted."""


def _pairs_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RecoveryKeyringError("duplicate JSON object key")
        result[key] = value
    return result


def _utc_timestamp(value, field: str) -> datetime:
    if not isinstance(value, str) or not value or len(value) > 64:
        raise RecoveryKeyringError(f"{field} must be an ISO-8601 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise RecoveryKeyringError(f"{field} must be an ISO-8601 UTC timestamp") from None
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise RecoveryKeyringError(f"{field} must include UTC timezone")
    return parsed.astimezone(timezone.utc)


def _canonical(payload: dict) -> bytes:
    try:
        return json.dumps(
            payload, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise RecoveryKeyringError("keyring payload is not canonical JSON data") from None


def _load_ed25519_public_key(material: bytes | str) -> Ed25519PublicKey:
    raw = material.encode("utf-8") if isinstance(material, str) else material
    if not isinstance(raw, bytes):
        raise RecoveryKeyringError("root public key must be bytes or PEM text")
    try:
        if raw.startswith(b"-----BEGIN"):
            key = serialization.load_pem_public_key(raw)
            if not isinstance(key, Ed25519PublicKey):
                raise TypeError("root key is not Ed25519")
            return key
        return Ed25519PublicKey.from_public_bytes(raw)
    except Exception:
        raise RecoveryKeyringError("root public key is invalid") from None


class RecoveryKeyringVerifier:
    """Verify an entire keyring against a separately provisioned root key."""

    REQUIRED_FIELDS = frozenset({
        "schema_version", "keyring_version", "issued_at", "expires_at", "keys",
    })

    def verify(
        self,
        document: str | bytes,
        *,
        root_public_key: bytes | str,
        now: datetime | None = None,
    ) -> tuple[int, str, Mapping[str, RecoveryTrustedKey]]:
        if not isinstance(document, (str, bytes)):
            raise TypeError("document must be UTF-8 JSON text or bytes")
        raw_bytes = document.encode("utf-8") if isinstance(document, str) else document
        if not raw_bytes or len(raw_bytes) > 64 * 1024:
            raise RecoveryKeyringError("keyring document is empty or exceeds 64 KiB")
        try:
            raw = json.loads(
                raw_bytes.decode("utf-8"), object_pairs_hook=_pairs_no_duplicates,
            )
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise RecoveryKeyringError("keyring is not valid UTF-8 JSON") from None
        if not isinstance(raw, dict):
            raise RecoveryKeyringError("keyring must be a JSON object")
        if set(raw) != self.REQUIRED_FIELDS | {"signature"}:
            raise RecoveryKeyringError("keyring fields are incomplete or unknown")

        signature_text = raw.pop("signature")
        if not isinstance(signature_text, str):
            raise RecoveryKeyringError("keyring signature must be base64 text")
        try:
            signature = base64.b64decode(signature_text, validate=True)
        except (ValueError, TypeError):
            raise RecoveryKeyringError("keyring signature is malformed") from None
        if len(signature) != 64 or base64.b64encode(signature).decode("ascii") != signature_text:
            raise RecoveryKeyringError("keyring signature is not canonical Ed25519")

        if type(raw["schema_version"]) is not int or raw["schema_version"] != 1:
            raise RecoveryKeyringError("unsupported keyring schema")
        version = raw["keyring_version"]
        if type(version) is not int or version < 1:
            raise RecoveryKeyringError("keyring_version must be a positive integer")
        issued = _utc_timestamp(raw["issued_at"], "issued_at")
        expires = _utc_timestamp(raw["expires_at"], "expires_at")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        current = current.astimezone(timezone.utc)
        if issued > current + timedelta(seconds=30) or expires <= current:
            raise RecoveryKeyringError("keyring is not currently valid")
        if expires <= issued or expires - issued > timedelta(days=90):
            raise RecoveryKeyringError("keyring validity window is invalid")

        entries = raw["keys"]
        if not isinstance(entries, list) or not entries or len(entries) > 128:
            raise RecoveryKeyringError("keyring must contain 1 to 128 keys")
        trusted: dict[str, RecoveryTrustedKey] = {}
        seen_material: set[bytes] = set()
        for entry in entries:
            required_key_fields = {
                "key_id", "public_key", "not_before", "expires_at", "revoked_at",
            }
            if not isinstance(entry, dict) or set(entry) not in (
                required_key_fields, required_key_fields | {"purpose"},
            ):
                raise RecoveryKeyringError("key entry fields are incomplete or unknown")
            purpose = entry.get("purpose", "recovery_admin")
            if not isinstance(purpose, str) or purpose not in {"recovery_admin", "release_signing"}:
                raise RecoveryKeyringError("key purpose is unsupported")
            key_id = entry["key_id"]
            if not isinstance(key_id, str) or not key_id.strip() or len(key_id) > 128:
                raise RecoveryKeyringError("key_id is invalid")
            if key_id in trusted:
                raise RecoveryKeyringError("duplicate key_id in keyring")
            encoded = entry["public_key"]
            if not isinstance(encoded, str):
                raise RecoveryKeyringError("recovery public key must be base64 text")
            try:
                key_bytes = base64.b64decode(encoded, validate=True)
            except (ValueError, TypeError):
                raise RecoveryKeyringError("recovery public key is malformed") from None
            if len(key_bytes) != 32 or base64.b64encode(key_bytes).decode("ascii") != encoded:
                raise RecoveryKeyringError("recovery public key is not canonical Ed25519")
            if key_bytes in seen_material:
                raise RecoveryKeyringError("same public key is assigned to multiple key IDs")
            seen_material.add(key_bytes)
            not_before = _utc_timestamp(entry["not_before"], "not_before")
            key_expires = (
                _utc_timestamp(entry["expires_at"], "key expires_at")
                if entry["expires_at"] is not None else None
            )
            revoked = (
                _utc_timestamp(entry["revoked_at"], "revoked_at")
                if entry["revoked_at"] is not None else None
            )
            if key_expires is not None and key_expires <= not_before:
                raise RecoveryKeyringError("key expiry must follow activation")
            if revoked is not None and revoked < not_before:
                raise RecoveryKeyringError("key revocation cannot precede activation")
            trusted[key_id] = RecoveryTrustedKey(
                public_key=key_bytes,
                not_before=not_before,
                expires_at=key_expires,
                revoked_at=revoked,
                purpose=purpose,
            )

        payload = _canonical(raw)
        try:
            _load_ed25519_public_key(root_public_key).verify(signature, payload)
        except Exception:
            raise RecoveryKeyringError("keyring root signature is invalid") from None
        return version, hashlib.sha256(payload).hexdigest(), trusted

    def verify_and_accept(
        self,
        document: str | bytes,
        *,
        root_public_key: bytes | str,
        version_store: "RecoveryKeyringVersionStore",
        now: datetime | None = None,
    ) -> Mapping[str, RecoveryTrustedKey]:
        """Verify root signature and persist anti-rollback state before returning keys."""
        version, digest, trusted = self.verify(
            document, root_public_key=root_public_key, now=now,
        )
        version_store.accept(version, digest)
        return trusted


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class RecoveryKeyringVersionStore:
    """Persist accepted keyring version/digest; not resistant to privileged rollback."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink() or (
            self.path.exists() and not stat.S_ISREG(self.path.lstat().st_mode)
        ):
            raise RecoveryKeyringError("keyring version database must be a regular non-symlink file")
        self._db = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        try:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("""
                CREATE TABLE IF NOT EXISTS accepted_keyring (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    version INTEGER NOT NULL,
                    digest TEXT NOT NULL
                )
            """)
            if os.name == "posix":
                for item in (self.path, Path(str(self.path) + "-wal"), Path(str(self.path) + "-shm")):
                    if item.exists() and not item.is_symlink():
                        item.chmod(0o600)
        except Exception:
            self._db.close()
            raise

    def accept(self, version: int, digest: str) -> None:
        if type(version) is not int or version < 1 or not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            raise RecoveryKeyringError("invalid keyring version or digest")
        self._db.execute("BEGIN IMMEDIATE")
        try:
            row = self._db.execute(
                "SELECT version,digest FROM accepted_keyring WHERE singleton=1"
            ).fetchone()
            if row is not None:
                old_version, old_digest = row
                if version < old_version:
                    raise RecoveryKeyringError("keyring rollback detected")
                if version == old_version and not hmac.compare_digest(digest, old_digest):
                    raise RecoveryKeyringError("keyring version was reused with different content")
                if version == old_version:
                    self._db.execute("COMMIT")
                    return
                self._db.execute(
                    "UPDATE accepted_keyring SET version=?,digest=? WHERE singleton=1",
                    (version, digest),
                )
            else:
                self._db.execute(
                    "INSERT INTO accepted_keyring(singleton,version,digest) VALUES(1,?,?)",
                    (version, digest),
                )
            self._db.execute("COMMIT")
        except Exception:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

    def close(self) -> None:
        self._db.close()
