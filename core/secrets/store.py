"""Fail-closed secret storage with redaction-safe references."""
from __future__ import annotations

import base64
import json
import os
import re
import sqlite3
import stat
from hashlib import sha256
from pathlib import Path
from secrets import token_bytes, token_urlsafe
from typing import Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class SecretStore(Protocol):
    def put(self, owner: str, value: str) -> str: ...
    def put_named(self, owner: str, secret_id: str, value: str) -> str: ...
    def get(self, owner: str, secret_id: str) -> str | None: ...
    def revoke(self, owner: str, secret_id: str) -> None: ...


def _normalize_owner(owner: str) -> str:
    if not isinstance(owner, str) or not owner.strip():
        raise ValueError("owner and non-empty secret value are required")
    return owner.strip()


def _normalize_value(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("owner and non-empty secret value are required")
    return value


def _normalize_secret_id(secret_id: str) -> str:
    if not isinstance(secret_id, str) or not secret_id.strip():
        raise ValueError("secret_id must be a non-empty string")
    return secret_id.strip()


def secret_reference(secret_id: str) -> str:
    normalized = _normalize_secret_id(secret_id)
    return f"secret://{sha256(normalized.encode('utf-8')).hexdigest()[:16]}"


class InMemorySecretStore:
    def __init__(self) -> None:
        self._values: dict[str, tuple[str, str]] = {}
        self._revoked: set[str] = set()

    def put(self, owner: str, value: str) -> str:
        owner = _normalize_owner(owner)
        value = _normalize_value(value)
        secret_id = token_urlsafe(24)
        self._values[secret_id] = (owner, value)
        return secret_id

    def put_named(self, owner: str, secret_id: str, value: str) -> str:
        owner = _normalize_owner(owner)
        secret_id = _normalize_secret_id(secret_id)
        value = _normalize_value(value)
        existing = self._values.get(secret_id)
        if existing is not None and existing[0] != owner:
            raise PermissionError("secret identifier belongs to another owner")
        self._values[secret_id] = (owner, value)
        self._revoked.discard(secret_id)
        return secret_id

    def get(self, owner: str, secret_id: str) -> str | None:
        owner = _normalize_owner(owner)
        secret_id = _normalize_secret_id(secret_id)
        record = self._values.get(secret_id)
        if record is None or secret_id in self._revoked or record[0] != owner:
            return None
        return record[1]

    def revoke(self, owner: str, secret_id: str) -> None:
        owner = _normalize_owner(owner)
        secret_id = _normalize_secret_id(secret_id)
        record = self._values.get(secret_id)
        if record is not None and record[0] == owner:
            self._revoked.add(secret_id)

    @staticmethod
    def reference(secret_id: str) -> str:
        return secret_reference(secret_id)


class EncryptedFileSecretStore:
    """Encrypted-at-rest local secret store with owner-scoped access.

    Secrets are encrypted with AES-256-GCM before being written to SQLite.
    The master key is stored in a separate file under the same per-user state
    directory with owner-only permissions on POSIX systems. This provides local
    OS-protected storage boundaries for Linux/macOS/Windows user profiles, but
    it is not a hardware-backed keystore or HSM.
    """

    _KEY_BYTES = 32
    _NONCE_BYTES = 12

    def __init__(self, database_path: str | Path, *, key_path: str | Path | None = None) -> None:
        self._db_path = Path(database_path).expanduser()
        self._key_path = Path(key_path).expanduser() if key_path is not None else self._db_path.with_suffix(".key")
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._key_path.parent.mkdir(parents=True, exist_ok=True)
        self._harden_posix_path(self._db_path.parent)
        self._key = self._load_or_create_key()
        self._conn = sqlite3.connect(str(self._db_path), isolation_level=None, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute("PRAGMA secure_delete=ON")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS secrets (
                secret_id TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            )
            """
        )
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_secrets_owner ON secrets(owner, revoked)")
        self._harden_posix_path(self._db_path)

    @staticmethod
    def _harden_posix_path(path: Path) -> None:
        if os.name != "posix" or not path.exists():
            return
        current = path.lstat()
        if stat.S_ISLNK(current.st_mode):
            raise PermissionError(f"refusing to chmod symlink: {path}")
        mode = 0o700 if stat.S_ISDIR(current.st_mode) else 0o600
        os.chmod(path, mode)

    def _load_or_create_key(self) -> bytes:
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
        # O_NOFOLLOW closes the leaf-symlink race on POSIX: checking the path
        # after open is too late because os.open would already have followed it.
        if os.name == "posix":
            flags |= getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self._key_path, flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise PermissionError("secret master key must be a regular file")
            if os.name == "posix":
                if info.st_nlink != 1:
                    raise PermissionError("secret master key must not be hard-linked")
                os.fchmod(fd, 0o600)
            if info.st_size > 128:
                raise ValueError("secret master key file is oversized")
            data = os.read(fd, 4096)
            if not data:
                key = token_bytes(self._KEY_BYTES)
                payload = base64.b64encode(key)
                if os.write(fd, payload) != len(payload):
                    raise OSError("short write while creating secret master key")
                os.fsync(fd)
                self._harden_posix_path(self._key_path)
                return key
            try:
                encoded = data.strip()
                if len(encoded) != 44:
                    raise ValueError("invalid encoded key length")
                key = base64.b64decode(encoded, validate=True)
            except Exception as exc:
                raise ValueError("secret master key is invalid") from exc
            if len(key) != self._KEY_BYTES:
                raise ValueError("secret master key has invalid length")
            self._harden_posix_path(self._key_path)
            return key
        finally:
            os.close(fd)

    def _aad(self, owner: str, secret_id: str) -> bytes:
        return json.dumps(
            {"owner": owner, "secret_id": secret_id, "v": 1},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    def put(self, owner: str, value: str) -> str:
        owner = _normalize_owner(owner)
        value = _normalize_value(value)
        secret_id = token_urlsafe(24)
        nonce = token_bytes(self._NONCE_BYTES)
        ciphertext = AESGCM(self._key).encrypt(nonce, value.encode("utf-8"), self._aad(owner, secret_id))
        with self._conn:
            self._conn.execute(
                "INSERT INTO secrets(secret_id, owner, nonce, ciphertext, revoked) VALUES (?, ?, ?, ?, 0)",
                (secret_id, owner, nonce, ciphertext),
            )
        self._harden_posix_path(self._db_path)
        return secret_id

    def put_named(self, owner: str, secret_id: str, value: str) -> str:
        """Create or replace an owner-scoped record under a stable identifier."""
        owner = _normalize_owner(owner)
        secret_id = _normalize_secret_id(secret_id)
        value = _normalize_value(value)
        nonce = token_bytes(self._NONCE_BYTES)
        ciphertext = AESGCM(self._key).encrypt(
            nonce, value.encode("utf-8"), self._aad(owner, secret_id)
        )
        with self._conn:
            existing = self._conn.execute(
                "SELECT owner FROM secrets WHERE secret_id = ?", (secret_id,)
            ).fetchone()
            if existing is not None and existing[0] != owner:
                raise PermissionError("secret identifier belongs to another owner")
            self._conn.execute(
                """INSERT INTO secrets(secret_id, owner, nonce, ciphertext, revoked)
                   VALUES (?, ?, ?, ?, 0)
                   ON CONFLICT(secret_id) DO UPDATE SET
                     nonce=excluded.nonce, ciphertext=excluded.ciphertext, revoked=0
                   WHERE secrets.owner=excluded.owner""",
                (secret_id, owner, nonce, ciphertext),
            )
        self._harden_posix_path(self._db_path)
        return secret_id

    def get(self, owner: str, secret_id: str) -> str | None:
        owner = _normalize_owner(owner)
        secret_id = _normalize_secret_id(secret_id)
        row = self._conn.execute(
            "SELECT owner, nonce, ciphertext, revoked FROM secrets WHERE secret_id = ?",
            (secret_id,),
        ).fetchone()
        if row is None:
            return None
        stored_owner, nonce, ciphertext, revoked = row
        if int(revoked) != 0 or stored_owner != owner:
            return None
        try:
            plaintext = AESGCM(self._key).decrypt(bytes(nonce), bytes(ciphertext), self._aad(owner, secret_id))
        except Exception:
            return None
        try:
            return plaintext.decode("utf-8")
        except UnicodeDecodeError:
            return None

    def revoke(self, owner: str, secret_id: str) -> None:
        owner = _normalize_owner(owner)
        secret_id = _normalize_secret_id(secret_id)
        with self._conn:
            self._conn.execute(
                "UPDATE secrets SET revoked = 1 WHERE secret_id = ? AND owner = ?",
                (secret_id, owner),
            )

    def list_named(self, owner: str, prefix: str) -> list[tuple[str, str]]:
        """Return decrypted active records owned by owner and matching a stable ID prefix."""
        owner = _normalize_owner(owner)
        if not isinstance(prefix, str) or not prefix:
            raise ValueError("secret identifier prefix is required")
        rows = self._conn.execute(
            "SELECT secret_id, nonce, ciphertext FROM secrets "
            "WHERE owner = ? AND revoked = 0 ORDER BY secret_id",
            (owner,),
        ).fetchall()
        records: list[tuple[str, str]] = []
        for secret_id, nonce, ciphertext in rows:
            if not isinstance(secret_id, str) or not secret_id.startswith(prefix):
                continue
            try:
                plaintext = AESGCM(self._key).decrypt(
                    bytes(nonce), bytes(ciphertext), self._aad(owner, secret_id),
                )
                records.append((secret_id, plaintext.decode("utf-8")))
            except Exception as exc:
                raise RuntimeError("encrypted secret record failed authentication") from exc
        return records

    def close(self) -> None:
        self._conn.close()

    @staticmethod
    def reference(secret_id: str) -> str:
        return secret_reference(secret_id)


class SecretRedactor:
    """Redact known secrets and common credential patterns from text."""

    _SENSITIVE_KEYS = ("password", "passwd", "secret", "token", "api_key", "apikey", "authorization", "credential")

    def __init__(self, secrets: list[str] | tuple[str, ...] | None = None) -> None:
        values = [] if secrets is None else list(secrets)
        cleaned = [v for v in values if isinstance(v, str) and v]
        # Redact longer secrets first to avoid partial masking.
        self._secrets = tuple(sorted(set(cleaned), key=len, reverse=True))

    def redact_text(self, text: str) -> str:
        if not isinstance(text, str) or not text:
            return "" if text == "" else text
        redacted = text
        for value in self._secrets:
            redacted = redacted.replace(value, "[REDACTED]")
        for marker in ("Bearer ", "Basic "):
            redacted = self._redact_auth_scheme(redacted, marker)

        # Redact common credential assignments in plain-text logs as well as
        # structured mappings. Preserve the field name and separator for triage.
        assignment = re.compile(
            r"""(?ix)
            (\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|
            password|passwd|secret|authorization|credential)\b)
            (\s*[:=]\s*)
            (?:"[^"]*"|'[^']*'|[^\s,;&}]+)
            """
        )
        redacted = assignment.sub(r"\1\2[REDACTED]", redacted)

        # Catch bearer-like credentials that arrive without an Authorization
        # header, plus compact JWTs. These patterns intentionally avoid
        # matching arbitrary long words or ordinary UUIDs.
        token_patterns = (
            re.compile(r"(?i)\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{20,}|sk-[A-Za-z0-9_-]{20,})\b"),
            re.compile(r"\b[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{16,}\b"),
        )
        for pattern in token_patterns:
            redacted = pattern.sub("[REDACTED]", redacted)

        # Private keys must never be copied into logs or tool results.
        redacted = re.sub(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            "[REDACTED PRIVATE KEY]",
            redacted,
            flags=re.IGNORECASE | re.DOTALL,
        )
        return redacted

    @staticmethod
    def _redact_auth_scheme(text: str, marker: str) -> str:
        lower = text.lower()
        needle = marker.lower()
        start = 0
        out: list[str] = []
        while True:
            idx = lower.find(needle, start)
            if idx < 0:
                out.append(text[start:])
                break
            token_start = idx + len(marker)
            end = token_start
            while end < len(text) and not text[end].isspace() and text[end] not in "\"',;)]}":
                end += 1
            out.append(text[start:token_start])
            out.append("[REDACTED]")
            start = end
        return "".join(out)

    def redact_mapping(self, data: dict) -> dict:
        if not isinstance(data, dict):
            raise TypeError("data must be a dict")
        return {k: self._redact_value(k, v) for k, v in data.items()}

    def _redact_value(self, key, value):
        if isinstance(key, str) and any(s in key.lower() for s in self._SENSITIVE_KEYS):
            return "[REDACTED]"
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return self.redact_mapping(value)
        if isinstance(value, list):
            return [self._redact_value(None, item) for item in value]
        if isinstance(value, tuple):
            return tuple(self._redact_value(None, item) for item in value)
        return value
