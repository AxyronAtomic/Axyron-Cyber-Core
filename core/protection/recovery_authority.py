"""Pure Ed25519 recovery-authorization verification for ARPS.

This module validates an authorization document but does not issue challenges,
consume nonces, persist replay state, or execute recovery actions. Those controls
must be provided by a durable Recovery Manager before any side effect.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Mapping

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_SCHEMA_VERSION = 1
_MAX_DOCUMENT_BYTES = 16 * 1024
_MAX_AUTHORIZATION_LIFETIME = timedelta(minutes=10)
_CLOCK_SKEW = timedelta(seconds=30)
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{43,128}$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_ACTIONS = frozenset({
    "quarantine_manifest_owned_component",
    "restore_manifest_owned_component",
    "restore_signed_release",
    "revalidate_installation",
    "rollback_restored_component",
})


class RecoveryAuthorizationError(ValueError):
    """Raised when a recovery authorization is malformed or not trusted."""


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RecoveryAuthorizationError("duplicate JSON object key")
        result[key] = value
    return result


def _canonical_json(payload: dict) -> bytes:
    try:
        return json.dumps(
            payload, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise RecoveryAuthorizationError("authorization payload is not canonical JSON data") from None


def _parse_timestamp(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value or len(value) > 64:
        raise RecoveryAuthorizationError(f"{field} must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise RecoveryAuthorizationError(f"{field} must be an ISO-8601 timestamp") from None
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise RecoveryAuthorizationError(f"{field} must include UTC timezone")
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class RecoveryTrustedKey:
    """A provisioned recovery public key with explicit rotation/revocation dates."""

    public_key: bytes | str
    not_before: datetime
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    purpose: str = "recovery_admin"


@dataclass(frozen=True, slots=True)
class VerifiedRecoveryAuthorization:
    key_id: str
    device_id: str
    installation_id: str
    incident_id: str
    nonce: str
    issued_at: datetime
    expires_at: datetime
    actions: tuple[str, ...]
    recovery_sequence: int
    target_release_digest: str | None
    target_plan_digest: str | None
    payload_sha256: str


class RecoveryAuthorizationVerifier:
    """Verify signatures and scope; deliberately does not consume replay tokens."""

    REQUIRED_FIELDS = frozenset({
        "schema_version", "key_id", "device_id", "installation_id",
        "incident_id", "nonce", "issued_at", "expires_at", "actions",
        "recovery_sequence",
    })
    OPTIONAL_FIELDS = frozenset({"target_release_digest", "target_plan_digest"})

    def verify(
        self,
        document: str | bytes,
        *,
        trusted_keyring: Mapping[str, bytes | str],
        expected_device_id: str,
        expected_installation_id: str,
        expected_incident_id: str,
        expected_nonce: str,
        minimum_recovery_sequence: int,
        now: datetime | None = None,
    ) -> VerifiedRecoveryAuthorization:
        if not isinstance(document, (str, bytes)):
            raise TypeError("document must be UTF-8 JSON text or bytes")
        raw_bytes = document.encode("utf-8") if isinstance(document, str) else document
        if not raw_bytes or len(raw_bytes) > _MAX_DOCUMENT_BYTES:
            raise RecoveryAuthorizationError("authorization document is empty or exceeds size limit")
        try:
            raw = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise RecoveryAuthorizationError("authorization document is not valid UTF-8 JSON") from None
        if not isinstance(raw, dict):
            raise RecoveryAuthorizationError("authorization document must be a JSON object")
        fields = set(raw)
        missing = self.REQUIRED_FIELDS - fields
        unknown = fields - self.REQUIRED_FIELDS - self.OPTIONAL_FIELDS - {"signature"}
        if missing or unknown or "signature" not in fields:
            raise RecoveryAuthorizationError("authorization fields are incomplete or unknown")

        signature_text = raw.pop("signature")
        if not isinstance(signature_text, str):
            raise RecoveryAuthorizationError("authorization signature must be base64 text")
        try:
            signature = base64.b64decode(signature_text, validate=True)
        except (ValueError, TypeError):
            raise RecoveryAuthorizationError("authorization signature is malformed") from None
        if len(signature) != 64 or base64.b64encode(signature).decode("ascii") != signature_text:
            raise RecoveryAuthorizationError("authorization signature is not canonical Ed25519")

        if type(raw["schema_version"]) is not int or raw["schema_version"] != _SCHEMA_VERSION:
            raise RecoveryAuthorizationError("unsupported recovery authorization schema")
        for field in ("key_id", "device_id", "installation_id", "incident_id"):
            value = raw[field]
            if not isinstance(value, str) or not value.strip() or len(value) > 256:
                raise RecoveryAuthorizationError(f"{field} is invalid")
        if raw["device_id"] != expected_device_id:
            raise RecoveryAuthorizationError("authorization is bound to a different device")
        if raw["installation_id"] != expected_installation_id:
            raise RecoveryAuthorizationError("authorization is bound to a different installation")
        if raw["incident_id"] != expected_incident_id:
            raise RecoveryAuthorizationError("authorization is bound to a different incident")
        nonce = raw["nonce"]
        if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
            raise RecoveryAuthorizationError("authorization nonce is malformed")
        if not isinstance(expected_nonce, str) or not hmac.compare_digest(nonce, expected_nonce):
            raise RecoveryAuthorizationError("authorization nonce does not match the active challenge")

        issued_at = _parse_timestamp(raw["issued_at"], "issued_at")
        expires_at = _parse_timestamp(raw["expires_at"], "expires_at")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        current = current.astimezone(timezone.utc)
        if issued_at > current + _CLOCK_SKEW:
            raise RecoveryAuthorizationError("authorization was issued in the future")
        if expires_at <= current - _CLOCK_SKEW:
            raise RecoveryAuthorizationError("authorization has expired")
        if expires_at <= issued_at or expires_at - issued_at > _MAX_AUTHORIZATION_LIFETIME:
            raise RecoveryAuthorizationError("authorization validity window is invalid")

        actions = raw["actions"]
        if not isinstance(actions, list) or not actions or len(actions) > len(_ALLOWED_ACTIONS):
            raise RecoveryAuthorizationError("authorization actions are empty or exceed the allowlist")
        if any(not isinstance(action, str) or action not in _ALLOWED_ACTIONS for action in actions):
            raise RecoveryAuthorizationError("authorization contains an unsupported action")
        if len(actions) != len(set(actions)):
            raise RecoveryAuthorizationError("authorization contains duplicate actions")
        if type(raw["recovery_sequence"]) is not int or raw["recovery_sequence"] < 1:
            raise RecoveryAuthorizationError("recovery_sequence must be a positive integer")
        if raw["recovery_sequence"] < minimum_recovery_sequence:
            raise RecoveryAuthorizationError("authorization recovery sequence is stale")
        target_digest = raw.get("target_release_digest")
        target_plan_digest = raw.get("target_plan_digest")
        if target_plan_digest is not None and (
            not isinstance(target_plan_digest, str) or not _DIGEST_RE.fullmatch(target_plan_digest)
        ):
            raise RecoveryAuthorizationError("target_plan_digest must be a lowercase SHA-256 digest")
        if target_digest is not None and (
            not isinstance(target_digest, str) or not _DIGEST_RE.fullmatch(target_digest)
        ):
            raise RecoveryAuthorizationError("target_release_digest must be a lowercase SHA-256 digest")

        key_id = raw["key_id"]
        key_material = trusted_keyring.get(key_id)
        if key_material is None:
            raise RecoveryAuthorizationError("recovery signing key is not trusted")
        if isinstance(key_material, RecoveryTrustedKey):
            if key_material.purpose != "recovery_admin":
                raise RecoveryAuthorizationError("key is not authorized for administrative recovery")
            not_before = key_material.not_before
            if not isinstance(not_before, datetime):
                raise RecoveryAuthorizationError("trusted key not_before must be a UTC timestamp")
            key_expires_at = key_material.expires_at
            revoked_at = key_material.revoked_at
            for field_name, timestamp in (
                ("not_before", not_before),
                ("expires_at", key_expires_at),
                ("revoked_at", revoked_at),
            ):
                if timestamp is not None and (
                    not isinstance(timestamp, datetime)
                    or timestamp.tzinfo is None
                    or timestamp.utcoffset() != timedelta(0)
                ):
                    raise RecoveryAuthorizationError(f"trusted key {field_name} must be timezone-aware UTC")
            if current < not_before:
                raise RecoveryAuthorizationError("recovery signing key is not active yet")
            if key_expires_at is not None and current >= key_expires_at:
                raise RecoveryAuthorizationError("recovery signing key has expired")
            if revoked_at is not None and current >= revoked_at:
                raise RecoveryAuthorizationError("recovery signing key has been revoked")
            key_material = key_material.public_key
        key_bytes = key_material.encode("utf-8") if isinstance(key_material, str) else key_material
        if not isinstance(key_bytes, bytes):
            raise RecoveryAuthorizationError("recovery public key material is invalid")
        try:
            if key_bytes.startswith(b"-----BEGIN"):
                public_key = serialization.load_pem_public_key(key_bytes)
                if not isinstance(public_key, Ed25519PublicKey):
                    raise TypeError("not Ed25519")
            else:
                public_key = Ed25519PublicKey.from_public_bytes(key_bytes)
            payload = _canonical_json(raw)
            public_key.verify(signature, payload)
        except Exception:
            raise RecoveryAuthorizationError("recovery authorization signature is invalid") from None

        return VerifiedRecoveryAuthorization(
            key_id=key_id,
            device_id=raw["device_id"],
            installation_id=raw["installation_id"],
            incident_id=raw["incident_id"],
            nonce=nonce,
            issued_at=issued_at,
            expires_at=expires_at,
            actions=tuple(actions),
            recovery_sequence=raw["recovery_sequence"],
            target_release_digest=target_digest,
            target_plan_digest=target_plan_digest,
            payload_sha256=hashlib.sha256(payload).hexdigest(),
        )
