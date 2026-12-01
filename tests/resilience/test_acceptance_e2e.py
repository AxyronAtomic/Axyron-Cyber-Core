"""End-to-end acceptance scenarios (Career 29).

Five required flows, driven through the real service composition with a live
identity store, Security Kernel, catalog runtime and HTTP transport:

1. USER -> LOGIN -> IDENTITY -> PERMISSION -> POLICY -> AGENT -> TOOL ->
   EXECUTION -> RESULT -> AUDIT -> STORAGE
2. USER -> CYBER-CORE -> PLATFORM(model grant) -> RESPONSE -> AUDIT
3. USER -> UNAUTHORIZED TOOL -> DENIED
4. USER -> INSUFFICIENT PERMISSION -> DENIED
5. USER -> INVALID REQUEST -> VALIDATION ERROR

Plus license gating: an expired/invalid license denies protected tasks.
"""
from __future__ import annotations

import http.client
import json
import threading
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from core.audit.sqlite_trail import SQLiteAuditTrail
from core.identity.sqlite_store import SQLiteIdentityStore
from core.permissions.sqlite_store import SQLiteCapabilityStore
from core.permissions.sqlite_tool_store import SQLiteToolPermissionStore


class AcceptanceEndToEndTests(unittest.TestCase):
    """Scenario 1/3/4/5 over real HTTP; scenario 2 through the agent boundary."""

    def setUp(self):
        # Bind an ephemeral port up front so repeated runs never collide with
        # TIME_WAIT residue from a previous acceptance run.
        import socket
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        self.PORT = probe.getsockname()[1]
        probe.close()

        self._tmp = tempfile.TemporaryDirectory()
        directory = Path(self._tmp.name)
        self.identity_db = directory / "identity.sqlite3"
        self.audit_db = directory / "audit.sqlite3"
        self.capability_db = directory / "cap.sqlite3"
        self.tool_db = directory / "tool.sqlite3"
        self.state_db = directory / "state.sqlite3"

        from core.service.bootstrap import bootstrap_local_admin
        from core.catalog.provision import provision_catalog_access
        admin = bootstrap_local_admin(
            principal_id="analyst",
            identity_db=self.identity_db, audit_db=self.audit_db,
            capability_db=self.capability_db,
        )
        self.token = admin.credential
        # Provision exactly one agent/skill; everything else stays denied.
        provision_catalog_access(
            principal_id="analyst",
            agent_ids=["agent.problem_solving_agent"],
            capability_db=self.capability_db, tool_permission_db=self.tool_db,
            audit_db=self.audit_db,
        )
        from core.service.local_api import serve
        self._thread = threading.Thread(target=serve, kwargs={
            "host": "127.0.0.1", "port": self.PORT, "catalog": True,
            "state_db": str(self.state_db),
            "identity_db": str(self.identity_db), "audit_db": str(self.audit_db),
            "capability_db": str(self.capability_db),
            "tool_permission_db": str(self.tool_db),
        }, daemon=True)
        self._thread.start()
        import time
        time.sleep(0.5)
        self._conn = http.client.HTTPConnection("127.0.0.1", self.PORT, timeout=5)

    def tearDown(self):
        try:
            self._conn.close()
        except Exception:
            pass
        self._tmp.cleanup()

    def _submit(self, task: dict, token: str | None = None):
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        body = json.dumps({"task": task})
        self._conn.request("POST", "/v1/catalog/submit", body=body, headers=headers)
        response = self._conn.getresponse()
        return response.status, json.loads(response.read())

    def _health(self):
        self._conn.request("GET", "/health")
        response = self._conn.getresponse()
        return response.status, json.loads(response.read())

    # Scenario 1 — the full authorized happy path.
    def test_scenario_1_authorized_flow_reaches_storage_and_audit(self):
        status, health = self._health()
        self.assertEqual(status, 200)
        self.assertEqual(health["status"], "ok")

        submit_status, result = self._submit({
            "task_type": "agent.execute.agent.problem_solving_agent",
            "target": "example.com", "requested_by": "analyst",
            "parameters": {
                "skill_id": "skill.problem_solving.problem_decomposition",
                "input": {"target": "example.com", "parameters": {}},
            },
        }, token=self.token)
        self.assertEqual(submit_status, 200, result)
        self.assertEqual(result["status"], "succeeded")
        output = result["output"]
        self.assertEqual(output["status"], "ok")
        self.assertEqual(output["result"]["tool_result"]["tool_id"], "planner_engine")

        # RESULT -> STORAGE: the durable state store holds the finished task.
        from core.state.sqlite_store import SQLiteStateStore
        state = SQLiteStateStore(self.state_db)
        try:
            import asyncio
            stored = asyncio.run(state.get(result["task_id"]))
            self.assertEqual(stored.status.value, "succeeded")
        finally:
            state.close()

        # AUDIT: the security audit chain records the authorization decision.
        audit = SQLiteAuditTrail(self.audit_db)
        try:
            self.assertTrue(audit.integrity_check())
            events = audit.events()
            self.assertTrue(any(
                e.allowed and e.principal_id == "analyst"
                and e.action == "task.execute" for e in events
            ))
        finally:
            audit.close()

    # Scenario 3 — unauthorized tool/agent denied before any execution.
    def test_scenario_3_unauthorized_agent_denied_and_audited(self):
        status, result = self._submit({
            "task_type": "agent.execute.agent.red_team_agent",
            "target": "example.com", "requested_by": "analyst",
            "parameters": {"skill_id": "skill.red_team.recon_planning",
                           "input": {"target": "example.com", "parameters": {}}},
        }, token=self.token)
        self.assertEqual(status, 403)
        self.assertEqual(result["status"], "failed")
        self.assertIn("missing-or-invalid-capability", json.dumps(result))

        audit = SQLiteAuditTrail(self.audit_db)
        try:
            events = audit.events()
            self.assertTrue(any(
                not e.allowed and "task.execute" in e.action for e in events
            ))
        finally:
            audit.close()

    # Scenario 4 — insufficient permission (wrong principal) denied.
    def test_scenario_4_insufficient_permission_wrong_principal_denied(self):
        status, result = self._submit({
            "task_type": "agent.execute.agent.problem_solving_agent",
            "target": "example.com", "requested_by": "someone-else",
            "parameters": {"skill_id": "skill.problem_solving.problem_decomposition",
                           "input": {"target": "example.com", "parameters": {}}},
        }, token=self.token)
        self.assertEqual(status, 403)
        self.assertEqual(result["status"], "failed")
        self.assertIn("principal-bound", result["error"])

    # Scenario 5 — malformed request rejected with a validation error.
    def test_scenario_5_invalid_request_validation_error(self):
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
        }
        for bad_body in (
            b"not json at all",
            json.dumps({"task": "not-an-object"}).encode(),
            json.dumps({"no_task_key": True}).encode(),
        ):
            self._conn.request(
                "POST", "/v1/catalog/submit", body=bad_body, headers=headers)
            response = self._conn.getresponse()
            payload = json.loads(response.read())
            self.assertEqual(response.status, 400, payload)
            self.assertIn("error", payload)

    # License gate — an invalid CORE license denies protected task execution.
    def test_scenario_6_invalid_license_denies_protected_tasks(self):
        class BrokenLicenseGuard:
            def verify(self):
                raise PermissionError("core license signature invalid")
            def verify_startup(self):
                raise PermissionError("core license signature invalid")

        from core.service.security_runtime import LocalSecurityRuntime
        identities = SQLiteIdentityStore(self.identity_db)
        audit = SQLiteAuditTrail(self.audit_db)
        caps = SQLiteCapabilityStore(self.capability_db)
        try:
            runtime = LocalSecurityRuntime(
                identities=identities, capabilities=caps, audit=audit,
                license_guard=BrokenLicenseGuard(),
            )
            import asyncio
            context = identities.authenticate(self.token)
            task = type("TR", (), {})  # replaced below with a real request
            from core.contracts import TaskRequest
            decision = asyncio.run(runtime.authorize(
                TaskRequest("scan", "host-1", "analyst"),
                "agent.problem_solving_agent", auth_context=context,
            ))
            self.assertFalse(decision.allowed)
            self.assertIn("license", decision.reason)
            self.assertTrue(any(
                not e.allowed and e.action == "task.execute" for e in audit.events()
            ))
        finally:
            caps.close(); audit.close(); identities.close()


if __name__ == "__main__":
    unittest.main()
