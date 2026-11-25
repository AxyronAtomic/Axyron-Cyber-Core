# MCP server identity and trust registry

Core now has an initial local registry for MCP server identity pins.

## Current behavior

- Requires a stable server ID, name, version, supported transport and operator-supplied provenance label.
- Computes a deterministic SHA-256 digest over those identity fields.
- Rejects a manifest whose digest does not match its metadata.
- Rejects duplicate registrations and unsupported transports.
- Verifies an observed identity digest against the registered pin.
- Supports explicit revocation; revoked identities fail verification.

## Security limits

This is a local trust-pin primitive, not a complete MCP security integration. The digest is not a digital signature and does not prove who operates a server. The provenance label is a claim supplied by the registering operator. A trusted enrollment workflow must obtain and approve the expected identity through an authenticated channel.

The registry does not yet:
- perform MCP initialization or protocol-version negotiation;
- authenticate remote HTTP peers or bind identity to TLS certificates;
- verify signed manifests, executable paths or package provenance;
- launch or supervise stdio servers;
- bind server tools/resources/prompts to Security Kernel permissions;
- persist pins or revocations across restarts.

Do not treat a matching digest alone as permission to execute a tool. Tool dispatch remains subject to the existing registry and Security Kernel authorization boundary.
