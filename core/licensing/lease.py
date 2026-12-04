"""Strict Ed25519/JWS verification for locally enforced Axyron-Core licenses.

This module verifies leases only. It never creates keys, signs tokens, performs
network requests, or persists state. The caller owns trusted public-key storage
and must persist last_seen_at securely to detect clock rollback.
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ISSUER = "https://api.axyronatomic.com"
AUDIENCE = "axyron-core"
PRODUCT = "axyron-core"
TOKEN_TYPE = "AXYRON-CORE-LICENSE+jwt"
MAX_TOKEN_BYTES = 16_384
MAX_OFFLINE_GRACE_SECONDS = 720 * 60 * 60
_KID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,200}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


class LicenseLeaseError(ValueError):
    """A malformed, untrusted, mismatched, or unusable license lease."""


@dataclass(frozen=True, slots=True)
class VerifiedLicenseLease:
    license_id: str
    jti: str
    account_id: str
    installation_id: str
    device_id: str
    plan_id: str
    issued_at: int
    not_before: int
    expires_at: int
    offline_until: int
    status: str
    key_id: str


def _reject_constant(value: str) -> None:
    raise ValueError("non-finite JSON constant")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _decode_segment(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment or not _B64URL_RE.fullmatch(segment):
        raise LicenseLeaseError("malformed license lease")
    try:
        raw = segment.encode("ascii")
        decoded = base64.urlsafe_b64decode(raw + b"=" * (-len(raw) % 4))
        if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != segment:
            raise ValueError("non-canonical base64url")
        return decoded
    except (ValueError, UnicodeEncodeError):
        raise LicenseLeaseError("malformed license lease") from None


def _parse_object(segment: str) -> dict[str, object]:
    try:
        value = json.loads(
            _decode_segment(segment).decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise LicenseLeaseError("malformed license lease") from None
    if not isinstance(value, dict):
        raise LicenseLeaseError("malformed license lease")
    return value


def _claim_string(payload: dict[str, object], name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise LicenseLeaseError("license lease has invalid claims")
    return value


def _claim_time(payload: dict[str, object], name: str) -> int:
    value = payload.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise LicenseLeaseError("license lease has invalid claims")
    return value


def verify_signed_lease(
    token: str,
    trusted_public_keys: Mapping[str, bytes],
    *,
    expected_device_id: str,
    expected_installation_id: str,
    now: int,
    platform_unreachable: bool = False,
    last_seen_at: int | None = None,
    allow_expired: bool = False,
) -> VerifiedLicenseLease:
    """Verify a compact EdDSA lease and bind it to this installation/device.

    Grace is accepted only when the caller has positively established that the
    Platform is unreachable. A known online denial/revocation must never set
    platform_unreachable. Clock rollback is rejected when last_seen_at is
    supplied and the wall clock moves backwards by more than 5 minutes.
    """
    if not isinstance(token, str) or not token or len(token.encode("utf-8", "ignore")) > MAX_TOKEN_BYTES:
        raise LicenseLeaseError("malformed license lease")
    if isinstance(now, bool) or not isinstance(now, int) or now < 0:
        raise ValueError("now must be a non-negative Unix timestamp")
    if last_seen_at is not None:
        if isinstance(last_seen_at, bool) or not isinstance(last_seen_at, int) or last_seen_at < 0:
            raise ValueError("last_seen_at must be a non-negative Unix timestamp")
        if now + 300 < last_seen_at:
            raise LicenseLeaseError("system clock rollback detected")
    if not isinstance(expected_device_id, str) or not _ID_RE.fullmatch(expected_device_id):
        raise ValueError("expected_device_id is invalid")
    if not isinstance(expected_installation_id, str) or not _ID_RE.fullmatch(expected_installation_id):
        raise ValueError("expected_installation_id is invalid")
    if not isinstance(platform_unreachable, bool):
        raise ValueError("platform_unreachable must be a boolean")
    if not isinstance(allow_expired, bool):
        raise ValueError("allow_expired must be a boolean")

    parts = token.split(".")
    if len(parts) != 3 or any(not part for part in parts):
        raise LicenseLeaseError("malformed license lease")
    header = _parse_object(parts[0])
    if header.get("alg") != "EdDSA" or header.get("typ") != TOKEN_TYPE:
        raise LicenseLeaseError("unsupported license lease format")
    kid = header.get("kid")
    if not isinstance(kid, str) or not _KID_RE.fullmatch(kid):
        raise LicenseLeaseError("unknown license signing key")
    public_key_bytes = trusted_public_keys.get(kid)
    if not isinstance(public_key_bytes, bytes) or len(public_key_bytes) != 32:
        raise LicenseLeaseError("unknown license signing key")
    try:
        signature = _decode_segment(parts[2])
        if len(signature) != 64:
            raise ValueError("invalid signature size")
        Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(
            signature, (parts[0] + "." + parts[1]).encode("ascii")
        )
    except (InvalidSignature, ValueError, TypeError):
        raise LicenseLeaseError("license signature verification failed") from None

    payload = _parse_object(parts[1])
    if payload.get("iss") != ISSUER or payload.get("aud") != AUDIENCE or payload.get("product") != PRODUCT:
        raise LicenseLeaseError("license lease issuer or product mismatch")
    license_id = _claim_string(payload, "license_id")
    jti = _claim_string(payload, "jti")
    account_id = _claim_string(payload, "account_id")
    installation_id = _claim_string(payload, "installation_id")
    device_id = _claim_string(payload, "device_id")
    plan_id = _claim_string(payload, "plan_id")
    if installation_id != expected_installation_id or device_id != expected_device_id:
        raise LicenseLeaseError("license lease is bound to another installation")

    issued_at = _claim_time(payload, "iat")
    not_before = _claim_time(payload, "nbf")
    expires_at = _claim_time(payload, "exp")
    offline_until = _claim_time(payload, "offline_until")
    if not (issued_at <= not_before <= expires_at <= offline_until):
        raise LicenseLeaseError("license lease time claims are inconsistent")
    if offline_until - expires_at > MAX_OFFLINE_GRACE_SECONDS:
        raise LicenseLeaseError("license lease offline grace exceeds policy")
    if issued_at > now + 300 or now < not_before:
        raise LicenseLeaseError("license lease is not yet valid")
    if now <= expires_at:
        status = "active"
    elif platform_unreachable and now <= offline_until:
        status = "offline_grace"
    elif allow_expired:
        status = "expired"
    else:
        raise LicenseLeaseError("license lease expired")

    return VerifiedLicenseLease(
        license_id=license_id, jti=jti, account_id=account_id,
        installation_id=installation_id, device_id=device_id,
        plan_id=plan_id, issued_at=issued_at, not_before=not_before,
        expires_at=expires_at, offline_until=offline_until,
        status=status, key_id=kid,
    )
