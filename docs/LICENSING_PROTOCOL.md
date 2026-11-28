# AXYRON-CORE Signed License Lease Protocol

## Status

This document defines the client-side verification contract. The verifier is implemented in core/licensing/lease.py, but the Platform-side lease issuer, activation response, trusted-key distribution, secure persistence, online revocation polling, and installer integration are not yet implemented. Do not issue production leases or enable paid CORE plans on this basis alone.

## Token format

Use compact JWS with Ed25519 (alg=EdDSA). Header:

- typ=AXYRON-CORE-LICENSE+jwt
- alg=EdDSA
- kid: immutable signing-key identifier

The signing input is the ASCII bytes base64url(header) + "." + base64url(payload). The signature is a 64-byte Ed25519 signature encoded as unpadded base64url. Reject duplicate JSON keys, unsupported algorithms, unknown key IDs, malformed segments, and oversized tokens.

## Required claims

| Claim | Meaning |
|---|---|
| iss | https://api.axyronatomic.com |
| aud | axyron-core |
| product | axyron-core |
| license_id | Stable license identifier |
| account_id | Owning Platform account |
| installation_id | Registered installation record |
| device_id | Installation-generated stable device UUID |
| plan_id | Entitled subscription plan |
| iat | Issued-at Unix timestamp |
| nbf | Not-before Unix timestamp |
| exp | Online lease expiration |
| offline_until | Last timestamp at which offline grace may be accepted |

Require iat <= nbf <= exp <= offline_until and cap offline grace at 720 hours. Grace is accepted only when the client has positively classified the Platform as unreachable; an online denial, expired subscription, or revocation must not be treated as a network outage.

## Verification and enforcement

1. Resolve kid against a locally trusted set of raw 32-byte Ed25519 public keys.
2. Verify the signature before trusting claims.
3. Enforce issuer, audience, product, claim types, timestamp ordering, and installation/device binding.
4. Treat the lease as active through exp. After that, accept only offline_grace when the Platform is unreachable and current time is no later than offline_until.
5. Persist last_seen_at in an OS-protected store and reject clock rollback greater than five minutes. The current verifier accepts the persisted timestamp as an input; secure persistence is a separate integration task.
6. Never use the lease to authorize individual cybersecurity actions. Local identity, policy, capability checks, approvals, and audit remain authoritative.

## Key management

The Ed25519 private key must exist only in the Platform signing environment (prefer a managed KMS/HSM when available). Never place it in CORE, the repository, build artifacts, or client configuration. Ship only public keys. Rotate by introducing a new kid, trusting old and new public keys during a bounded overlap, then removing the retired key only after all valid leases signed by it have expired including offline grace. Key revocation must fail closed and force reactivation.

## Local persistence foundation\n\nCORE now has a `LocalLicenseStateStore` backed by the existing AES-256-GCM encrypted secret store. It persists a stable device UUID, installation ID, signed lease token, and monotonic `last_seen_at` value. The master key currently lives in a separate per-user file; POSIX permissions are restricted, but this is not a native Windows Credential Manager/macOS Keychain/Linux Secret Service integration and must not be described as hardware-backed or OS-keychain storage. The persistence primitive does not yet perform activation, verify leases on service startup, or gate engine availability.\n\n## Outstanding integration work

- Platform: signing service, secret/KMS integration, lease issuance and renewal endpoints, revocation semantics, and tests.
- CORE: authenticated activation flow, trusted-key provisioning/rotation, native OS credential-manager integration for the encryption master key, and service-start enforcement using the verified cached lease. The current local persistence uses AES-256-GCM with a separate per-user key file; it is not yet native keychain storage.
- Product: subscription-to-plan entitlements, customer-visible device management, installer packaging, and release signing.

The current Platform API foundation exposes registration and entitlement status only. It does not yet issue a signed token. This client verifier alone does not activate licensing.
