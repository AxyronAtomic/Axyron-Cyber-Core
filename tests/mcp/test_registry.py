from __future__ import annotations

import unittest

from core.mcp import MCPServerManifest, MCPServerRegistry, mcp_identity_digest


def _manifest(**overrides):
    fields = dict(
        server_id="scanner.local",
        name="Local Scanner",
        version="1.2.0",
        transport="stdio",
        provenance="operator-approved-package",
    )
    fields.update(overrides)
    fields["identity_digest"] = mcp_identity_digest(
        server_id=fields["server_id"], name=fields["name"],
        version=fields["version"], transport=fields["transport"],
        provenance=fields["provenance"],
    )
    return MCPServerManifest(**fields)


class MCPServerRegistryTests(unittest.TestCase):
    def test_registers_and_verifies_only_pinned_identity(self):
        registry = MCPServerRegistry()
        manifest = _manifest()
        registry.register(manifest)
        self.assertTrue(registry.verify(manifest.server_id,
                                        observed_identity_digest=manifest.identity_digest))
        self.assertFalse(registry.verify(manifest.server_id,
                                         observed_identity_digest="0" * 64))

    def test_rejects_identity_metadata_tampering(self):
        manifest = _manifest()
        altered = MCPServerManifest(
            server_id=manifest.server_id, name="Impostor",
            version=manifest.version, transport=manifest.transport,
            identity_digest=manifest.identity_digest, provenance=manifest.provenance,
        )
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            MCPServerRegistry().register(altered)

    def test_duplicate_registration_and_revocation_fail_closed(self):
        registry = MCPServerRegistry()
        manifest = _manifest()
        registry.register(manifest)
        with self.assertRaisesRegex(ValueError, "already registered"):
            registry.register(manifest)
        registry.revoke(manifest.server_id)
        self.assertFalse(registry.verify(manifest.server_id,
                                         observed_identity_digest=manifest.identity_digest))
        self.assertFalse(registry.get(manifest.server_id).manifest.enabled)

    def test_rejects_unsupported_transport_and_malformed_digest(self):
        with self.assertRaisesRegex(ValueError, "unsupported MCP transport"):
            _manifest(transport="websocket")
        with self.assertRaisesRegex(ValueError, "lowercase SHA-256"):
            MCPServerManifest("bad", "Bad", "1", "stdio", "not-a-digest", "manual")

    def test_identity_digest_is_deterministic_and_field_bound(self):
        manifest = _manifest()
        self.assertEqual(
            manifest.identity_digest,
            mcp_identity_digest(server_id=manifest.server_id, name=manifest.name,
                                version=manifest.version, transport=manifest.transport,
                                provenance=manifest.provenance),
        )
        self.assertNotEqual(
            manifest.identity_digest,
            mcp_identity_digest(server_id=manifest.server_id, name="Changed",
                                version=manifest.version, transport=manifest.transport,
                                provenance=manifest.provenance),
        )


if ( __name__ == "__main__"):
    unittest.main()
