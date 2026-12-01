from __future__ import annotations

import unittest

from core.audit import InMemoryAuditTrail
from core.contracts import AgentManifest
from core.identity import InMemoryIdentityStore
from core.permissions import CapabilitySet
from core.permissions.tool import ToolPermission, ToolPermissionSet
from core.permissions.tool_executor import AuthorizedToolExecutor, ToolInvocation
from core.permissions.tool_registry import ToolManifest, handler_digest
from core.policy_engine.kernel import SecurityKernelAuthorizer


class ToolSchemaBoundaryTests(unittest.TestCase):
    def make(self):
        from core.identity import PrincipalType, SecurityPrincipal
        permissions = ToolPermissionSet()
        identities = InMemoryIdentityStore()
        identities.register(SecurityPrincipal("operator", PrincipalType.LOCAL_USER))
        context = identities.authenticate(identities.issue_credential("operator"))
        kernel = SecurityKernelAuthorizer(
            identities=identities,
            capabilities=CapabilitySet(),
            audit=InMemoryAuditTrail(),
            tool_permissions=permissions,
        )
        manifest = AgentManifest("scanner", "scanner", frozenset({"scan"}))
        kernel.register_agent(manifest)
        permissions.grant(ToolPermission("p1", "scanner", "code_analyzer", "execute", "host-1"))
        executor = AuthorizedToolExecutor(authorizer=kernel)
        return manifest, executor, context

    def test_invalid_input_is_rejected_before_handler(self):
        manifest, executor, context = self.make()
        calls = []
        handler = lambda host: calls.append(host) or {"ok": True}
        executor.register(ToolManifest(
            "code_analyzer", "safe", "1", "test", handler_digest(handler),
            input_schema={"type": "object", "properties": {"host": {"type": "string"}}, "required": ["host"], "additionalProperties": False},
            output_schema={"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"], "additionalProperties": False},
        ), handler)
        with self.assertRaises(ValueError):
            executor.execute(ToolInvocation("scanner", manifest, "code_analyzer", "execute", "host-1", arguments={"host": 123}, principal_id="operator", auth_context=context))
        self.assertEqual(calls, [])

    def test_output_schema_rejects_and_redacts_sensitive_keys(self):
        manifest, executor, context = self.make()
        handler = lambda host: {"host": host, "token": "secret"}
        executor.register(ToolManifest(
            "code_analyzer", "safe", "1", "test", handler_digest(handler),
            input_schema={"type": "object", "properties": {"host": {"type": "string"}}, "required": ["host"], "additionalProperties": False},
            output_schema={"type": "object", "properties": {"host": {"type": "string"}, "token": {"type": "string"}}, "required": ["host", "token"], "additionalProperties": False},
        ), handler)
        result = executor.execute(ToolInvocation("scanner", manifest, "code_analyzer", "execute", "host-1", arguments={"host": "host-1"}, principal_id="operator", auth_context=context))
        self.assertEqual(result["host"], "host-1")
        self.assertEqual(result["token"], "[REDACTED]")


if __name__ == "__main__":
    unittest.main()
