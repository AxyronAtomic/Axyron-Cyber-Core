from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from core.audit.trail import InMemoryAuditTrail
from core.permissions.capability import CapabilitySet
from core.contracts import TaskRequest
from core.policy_engine.decision import PolicyDecision
from core.protection.sqlite_store import ARPSStateStore
from core.protection.state_machine import ARPSEvent, ARPSState
from core.service.security_runtime import LocalSecurityRuntime, _LicenseGuardedAuthorizer
from core.service.local_api import initialize_local_security_runtime


class _Delegate:
    def __init__(self):
        self.authorize_calls = 0
        self.revalidate_calls = 0

    async def authorize(self, task, agent_id, **kwargs):
        self.authorize_calls += 1
        return PolicyDecision(True, "delegate-allowed")

    async def revalidate(self, task, agent_id, **kwargs):
        self.revalidate_calls += 1
        return PolicyDecision(True, "delegate-allowed")


class ARPSRuntimeGateTests(unittest.TestCase):
    def _runtime(self, store):
        runtime = LocalSecurityRuntime.__new__(LocalSecurityRuntime)
        runtime.arps_state_store = store
        runtime.audit = InMemoryAuditTrail()
        runtime._integrity_valid = lambda: True
        runtime._license_valid = lambda: True
        return runtime

    def _task(self):
        return TaskRequest(
            task_type="diagnostic",
            target="local",
            requested_by="principal-1",
            parameters={},
        )

    def test_unverified_persisted_state_denies_authorization_before_delegate(self):
        with tempfile.TemporaryDirectory() as directory:
            with ARPSStateStore(Path(directory) / "arps.sqlite3") as store:
                runtime = self._runtime(store)
                delegate = _Delegate()
                authorizer = _LicenseGuardedAuthorizer(delegate, runtime)
                result = asyncio.run(authorizer.authorize(self._task(), "agent-1"))
                self.assertFalse(result.allowed)
                self.assertEqual(result.reason, "arps-protection-state-blocks-operation")
                self.assertEqual(delegate.authorize_calls, 0)
                events = runtime.audit.events()
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0].event_type, "authorization.arps")
                self.assertFalse(events[0].allowed)

    def test_lockdown_and_review_states_deny_revalidation(self):
        with tempfile.TemporaryDirectory() as directory:
            with ARPSStateStore(Path(directory) / "arps.sqlite3") as store:
                store.transition(ARPSEvent.INITIAL_LICENSE_REVIEW)
                runtime = self._runtime(store)
                delegate = _Delegate()
                authorizer = _LicenseGuardedAuthorizer(delegate, runtime)
                result = asyncio.run(authorizer.revalidate(self._task(), "agent-1"))
                self.assertFalse(result.allowed)
                self.assertEqual(delegate.revalidate_calls, 0)

    def test_verified_normal_state_allows_delegate_path(self):
        with tempfile.TemporaryDirectory() as directory:
            with ARPSStateStore(Path(directory) / "arps.sqlite3") as store:
                store.transition(ARPSEvent.INITIAL_VERIFICATION_PASSED)
                runtime = self._runtime(store)
                delegate = _Delegate()
                authorizer = _LicenseGuardedAuthorizer(delegate, runtime)
                result = asyncio.run(authorizer.authorize(self._task(), "agent-1"))
                self.assertTrue(result.allowed)
                self.assertEqual(delegate.authorize_calls, 1)

    def test_arps_store_alone_activates_guarded_authorizer(self):
        with tempfile.TemporaryDirectory() as directory:
            with ARPSStateStore(Path(directory) / "arps.sqlite3") as store:
                runtime = LocalSecurityRuntime(
                    identities=object(),
                    capabilities=CapabilitySet(),
                    audit=InMemoryAuditTrail(),
                    arps_state_store=store,
                )
                self.assertIsInstance(runtime.authorizer, _LicenseGuardedAuthorizer)
                self.assertFalse(runtime._arps_valid())

    def test_catalog_submission_is_denied_when_arps_state_is_unverified(self):
        runtime = LocalSecurityRuntime.__new__(LocalSecurityRuntime)
        runtime.arps_state_store = type("UnverifiedStore", (), {"state": ARPSState.UNVERIFIED})()
        runtime.audit = InMemoryAuditTrail()
        task = self._task()
        result = asyncio.run(runtime.submit_catalog_task(
            principal_id="principal-1",
            auth_context=None,
            task=task,
        ))
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error"], "arps-protection-state-blocks-operation")
        self.assertEqual(runtime.audit.events()[0].event_type, "authorization.arps")

    def test_service_composition_assesses_and_persists_clean_startup(self):
        class IntegrityGuard:
            def verify(self):
                return type("Report", (), {"verified": True, "findings": (), "clean": True})()

            def verify_startup(self):
                return self.verify()

            def verify_runtime(self):
                return self.verify()

        class LicenseGuard:
            def verify(self):
                return type("Lease", (), {"status": "active"})()

            def verify_startup(self):
                return self.verify()

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            handle = initialize_local_security_runtime(
                capabilities=CapabilitySet(),
                identity_db=root / "identity.sqlite3",
                audit_db=root / "audit.sqlite3",
                arps_db=root / "arps.sqlite3",
                integrity_guard=IntegrityGuard(),
                license_guard=LicenseGuard(),
            )
            try:
                self.assertEqual(handle.arps_state_store.state, ARPSState.NORMAL)
                self.assertTrue(handle.runtime._arps_valid())
            finally:
                handle.close()

    def test_service_composition_without_trust_guard_stays_in_review(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            handle = initialize_local_security_runtime(
                capabilities=CapabilitySet(),
                identity_db=root / "identity.sqlite3",
                audit_db=root / "audit.sqlite3",
                arps_db=root / "arps.sqlite3",
            )
            try:
                self.assertEqual(handle.arps_state_store.state, ARPSState.TRUST_REVIEW)
                self.assertFalse(handle.runtime._arps_valid())
            finally:
                handle.close()

    def test_state_store_integrity_error_fails_closed(self):
        class BrokenStore:
            @property
            def state(self):
                raise RuntimeError("tampered state database")

        runtime = self._runtime(BrokenStore())
        self.assertFalse(runtime._arps_valid())
        decision = runtime._deny_arps(self._task(), "task.execute")
        self.assertFalse(decision.allowed)


if __name__ == "__main__":
    unittest.main()
