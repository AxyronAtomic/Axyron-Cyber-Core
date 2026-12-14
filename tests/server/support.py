"""Shared fixtures for server control-plane tests.

No private signing key is committed: every test that needs an entitlement
generates a throwaway Ed25519 key pair in memory.
"""
from __future__ import annotations

import base64
import json
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from core.server.config import ServerSettings
from core.server.db import Database

TEST_KEY_ID = "test-key-1"


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def settings_env(root: Path, **overrides: str | None) -> dict[str, str]:
    env = {
        "AXYRON_SERVER_ENV": "test",
        "AXYRON_SERVER_AUTH_MODE": "local",
        "AXYRON_SERVER_DATABASE_URL": f"sqlite:///{root}/server.db",
        "AXYRON_SERVER_SECRET_KEY": b64url(b"k" * 48),
        "AXYRON_SERVER_PUBLIC_BASE_URL": "http://127.0.0.1:8080",
        "AXYRON_SERVER_ARTIFACT_ROOT": str(root / "artifacts"),
    }
    for key, value in overrides.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    return env


def make_settings(root: Path, **overrides: str | None) -> ServerSettings:
    return ServerSettings.from_env(settings_env(root, **overrides))


def make_db(root: Path, *, name: str = "server.db") -> Database:
    db = Database(f"sqlite:///{root}/{name}")
    db.migrate()
    return db


def make_keypair() -> tuple[Ed25519PrivateKey, bytes]:
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return private, public


def write_keystore(path: Path, public: bytes, key_id: str = TEST_KEY_ID) -> Path:
    path.write_text(json.dumps({key_id: b64url(public)}), encoding="utf-8")
    return path


def entitlement_token(
    private: Ed25519PrivateKey,
    *,
    tenant_id: str,
    plan_id: str = "advanced",
    status: str = "active",
    key_id: str = TEST_KEY_ID,
    now: int | None = None,
    ttl: int = 3600,
    lifetime: int = 3600,
    limits: dict | None = None,
    agents: list[str] | None = None,
    tool_access: str | None = None,
    period_start: int | None = None,
    period_end: int | None = None,
    **payload_overrides,
) -> str:
    current = int(time.time()) if now is None else int(now)
    start = (current - 86400) if period_start is None else int(period_start)
    end = (current + 30 * 86400) if period_end is None else int(period_end)
    payload = {
        "iss": "https://api.axyronatomic.com",
        "aud": "axyron-core-server",
        "product": "axyron-core",
        "tenant_id": tenant_id,
        "account_id": "acct-" + tenant_id[:8],
        "plan_id": plan_id,
        "status": status,
        "period_start": start,
        "period_end": end,
        "iat": current,
        "nbf": current,
        "exp": current + lifetime,
        "jti": f"ent-{tenant_id[:8]}-{current}",
        "limits": {} if limits is None else limits,
        "agents": [] if agents is None else agents,
    }
    if tool_access is not None:
        payload["tool_access"] = tool_access
    payload.update(payload_overrides)
    header = {
        "alg": "EdDSA",
        "typ": "AXYRON-CORE-ENTITLEMENT+jwt",
        "kid": key_id,
    }
    signing_input = (
        b64url(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
        + "."
        + b64url(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    )
    signature = private.sign(signing_input.encode("ascii"))
    return signing_input + "." + b64url(signature)
