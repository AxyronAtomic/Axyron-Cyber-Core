from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.identity.models import AuthContext, PrincipalType, SecurityPrincipal
from core.permissions.capability import CapabilitySet
from core.service.assessment_outbox import build_assessment_outbox_runtime_from_security_handle
from core.service.local_api import initialize_local_security_runtime


class AssessmentOutboxRuntimeCompositionTests(unittest.TestCase):
    def test_builds_runtime_from_explicit_security_handle_and_auth_context(self):
        with tempfile.TemporaryDirectory() as directory:
            security = initialize_local_security_runtime(
                capabilities=CapabilitySet(),
                identity_db=Path(directory) / "identity.sqlite3",
                audit_db=Path(directory) / "audit.sqlite3",
            )
            try:
                security.identities.register(SecurityPrincipal("principal-1", PrincipalType.LOCAL_USER))
                token = security.identities.issue_credential("principal-1")
                context = security.runtime.authenticate(token)
                self.assertIsInstance(context, AuthContext)
                built = build_assessment_outbox_runtime_from_security_handle(
                    security=security,
                    auth_context=context,
                    agent_id="assessment-agent",
                    soc_db_path=Path(directory) / "soc.sqlite3",
                )
                try:
                    self.assertEqual(built["principal_id"], "principal-1")
                    self.assertEqual(built["agent_id"], "assessment-agent")
                    self.assertIs(built["adapter"]._auth_context, context)
                    self.assertIs(built["adapter"]._authorizer, security.runtime.authorizer)
                finally:
                    built["case_store"].close()
                    built["evidence_store"].close()
            finally:
                security.close()

    def test_rejects_invalid_auth_context(self):
        with tempfile.TemporaryDirectory() as directory:
            security = initialize_local_security_runtime(
                capabilities=CapabilitySet(),
                identity_db=Path(directory) / "identity.sqlite3",
                audit_db=Path(directory) / "audit.sqlite3",
            )
            try:
                bad = AuthContext.now(SecurityPrincipal("missing", PrincipalType.LOCAL_USER), "cred")
                with self.assertRaises(PermissionError):
                    build_assessment_outbox_runtime_from_security_handle(
                        security=security,
                        auth_context=bad,
                        agent_id="assessment-agent",
                        soc_db_path=Path(directory) / "soc.sqlite3",
                    )
            finally:
                security.close()


if __name__ == "__main__":
    unittest.main()
