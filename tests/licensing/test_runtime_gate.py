from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.audit.trail import InMemoryAuditTrail
from core.contracts import TaskRequest
from core.identity.models import PrincipalType, SecurityPrincipal
from core.identity.sqlite_store import SQLiteIdentityStore
from core.licensing.lease import (
    AUDIENCE, ISSUER, PRODUCT, TOKEN_TYPE, LicenseLeaseError,
)
from core.licensing.runtime_gate import LocalLicenseRuntimeGate
from core.licensing.state import LocalLicenseStateStore
from core.permissions.capability import CapabilitySet
from core.secrets import InMemorySecretStore
from core.service.local_api import serve
from core.service.security_runtime import LocalSecurityRuntime


class LocalLicenseRuntimeGateTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.backend = InMemorySecretStore()
        self.state = LocalLicenseStateStore(self.backend)
        self.private = Ed25519PrivateKey.generate()
        self.public = self.private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.now = 2_000_000_000
        self.installation_id = str(uuid4())
        self.device_id = self.state.ensure_device_id()

    def tearDown(self):
        self.state.close()

    def _token(self, *, expires_at=None):
        def b64(raw):
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        exp = self.now + 3600 if expires_at is None else expires_at
        header = b64(json.dumps({
            "alg": "EdDSA", "typ": TOKEN_TYPE, "kid": "pinned-key",
        }, separators=(",", ":")).encode())
        claims = b64(json.dumps({
            "iss": ISSUER, "aud": AUDIENCE, "product": PRODUCT,
            "license_id": "subscription-1", "jti": str(uuid4()), "account_id": "account-1",
            "installation_id": self.installation_id, "device_id": self.device_id,
            "plan_id": "core-pro", "iat": self.now - 30,
            "nbf": self.now - 30, "exp": exp,
            "offline_until": exp + 72 * 3600,
        }, separators=(",", ":")).encode())
        message = (header + "." + claims).encode("ascii")
        return message.decode() + "." + b64(self.private.sign(message))

    def _gate(self, clock=None):
        return LocalLicenseRuntimeGate(
            self.state, trusted_public_keys={"pinned-key": self.public},
            clock=clock or (lambda: self.now),
        )

    def test_startup_fails_closed_without_cached_lease(self):
        with self.assertRaises(LicenseLeaseError):
            self._gate().verify_startup()

    def test_startup_accepts_verified_cached_lease(self):
        token = self._token()
        self.state.verify_and_store_lease(
            installation_id=self.installation_id, token=token,
            trusted_public_keys={"pinned-key": self.public}, now=self.now,
        )
        verified = self._gate().verify_startup()
        self.assertEqual(verified.status, "active")

    def test_expired_lease_does_not_get_implicit_offline_grace(self):
        token = self._token(expires_at=self.now - 1)
        self.state.verify_and_store_lease(
            installation_id=self.installation_id, token=token,
            trusted_public_keys={"pinned-key": self.public},
            now=self.now - 10,
        )
        with self.assertRaises(LicenseLeaseError):
            self._gate().verify()

    async def test_runtime_denies_and_audits_when_license_is_invalid(self):
        with tempfile.TemporaryDirectory() as directory:
            identities = SQLiteIdentityStore(Path(directory) / "identity.sqlite3")
            identities.register(SecurityPrincipal("operator", PrincipalType.LOCAL_USER))
            token = identities.issue_credential("operator")
            context = identities.authenticate(token)
            audit = InMemoryAuditTrail()
            runtime = LocalSecurityRuntime(
                identities=identities, capabilities=CapabilitySet(), audit=audit,
                license_guard=self._gate(),
            )
            task = TaskRequest("maintenance.status", "local", "operator")
            decision = await runtime.authorize(task, "status-agent", auth_context=context)
            self.assertFalse(decision.allowed)
            self.assertEqual(decision.reason, "valid-core-license-required")
            self.assertEqual(audit.events()[-1].event_type, "authorization.license")
            self.assertTrue(audit.verify())
            identities.close()

    async def test_orchestrator_dispatch_rechecks_license_after_expiry(self):
        token = self._token(expires_at=self.now + 10)
        self.state.verify_and_store_lease(
            installation_id=self.installation_id, token=token,
            trusted_public_keys={"pinned-key": self.public}, now=self.now,
        )
        clock = [self.now]
        gate = self._gate(clock=lambda: clock[0])
        with tempfile.TemporaryDirectory() as directory:
            identities = SQLiteIdentityStore(Path(directory) / "identity.sqlite3")
            identities.register(SecurityPrincipal("operator", PrincipalType.LOCAL_USER))
            bearer = identities.issue_credential("operator")
            context = identities.authenticate(bearer)
            audit = InMemoryAuditTrail()
            runtime = LocalSecurityRuntime(
                identities=identities, capabilities=CapabilitySet(), audit=audit,
                license_guard=gate,
            )
            task = TaskRequest("maintenance.status", "local", "operator")
            # First check passes license verification (the policy may still deny the task).
            await runtime.revalidate(task, "status-agent", auth_context=context)
            clock[0] = self.now + 11
            decision = await runtime.authorizer.revalidate(
                task, "status-agent", auth_context=context,
            )
            self.assertFalse(decision.allowed)
            self.assertEqual(decision.reason, "valid-core-license-required")
            self.assertEqual(audit.events()[-1].event_type, "authorization.license")
            identities.close()

    def test_required_service_verifies_license_before_listener_start(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(LicenseLeaseError):
                serve(
                    state_db=root / "state.sqlite3",
                    identity_db=root / "identity.sqlite3",
                    audit_db=root / "audit.sqlite3",
                    capability_db=root / "capabilities.sqlite3",
                    tool_permission_db=root / "tool-permissions.sqlite3",
                    license_guard=self._gate(),
                    require_license=True,
                )

    def test_service_can_require_license_but_refuses_missing_gate(self):
        with self.assertRaisesRegex(RuntimeError, "no trusted license gate"):
            serve(require_license=True)


if __name__ == "__main__":
    unittest.main()
