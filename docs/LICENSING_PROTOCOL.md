# AXYRON-CORE Signed License Lease Protocol

## Current integration status

The CORE repository now contains:
- Ed25519 compact-JWS verification in `core/licensing/lease.py`.
- Encrypted local persistence for the stable device UUID, installation ID, signed lease, and last verified time in `core/licensing/state.py`.
- Browser-based OAuth 2.0 authorization-code + PKCE in `core/licensing/oauth.py`.
- Authenticated installation registration, lease acquisition, and renewal in `core/licensing/activation.py`.
- A local runtime gate that verifies the cached lease at service startup and again at protected operation boundaries.
- Linux, macOS, and Windows installers that create a license-required service configuration and identify the trusted public-key file location.

The ATOMIC API has corresponding OAuth, installation-registration, revocation, and Ed25519 lease-issuance routes. Its latest API deployment has succeeded. Railway production configuration exposes the expected signing-variable names, but their secret values have not been read or independently validated; this does not prove that the active private key matches a client-distributed public key. No complete end-to-end activation has been performed against a paid account. Do not enable paid CORE entitlements or claim production activation is fully validated until the signing-key pair and client trust anchor are verified.

## Token format

Use compact JWS with Ed25519 (`alg=EdDSA`). Header:
- `typ=AXYRON-CORE-LICENSE+jwt`
- `alg=EdDSA`
- `kid`: immutable signing-key identifier

The signing input is the ASCII bytes `base64url(header) + "." + base64url(payload)`. The signature is a 64-byte Ed25519 signature encoded as unpadded base64url. Reject duplicate JSON keys, unsupported algorithms, unknown key IDs, non-canonical base64url segments, malformed segments, and oversized tokens.

## Required claims

| Claim | Meaning |
|---|---|
| `iss` | `https://api.axyronatomic.com` |
| `aud` | `axyron-core` |
| `product` | `axyron-core` |
| `license_id` | Stable license/subscription identifier |
| `jti` | Unique lease identifier persisted by Platform; must match the API registry record |
| `account_id` | Owning Platform account |
| `installation_id` | Registered installation record |
| `device_id` | Installation-generated stable device UUID |
| `plan_id` | Entitled subscription plan |
| `iat` | Issued-at Unix timestamp |
| `nbf` | Not-before Unix timestamp |
| `exp` | Online lease expiration |
| `offline_until` | Last timestamp at which offline grace may be accepted |

Require `iat <= nbf <= exp <= offline_until` and cap offline grace at 720 hours. Grace is accepted only when the caller positively classifies the Platform as unreachable; an online denial, expired subscription, or revocation must not be treated as a network outage.

## Activation flow

Run the following from an installed CORE environment after the trusted public key file has been provisioned:

```sh
axyron-core core-activate --license-public-keys /path/to/core-license-keys.json
```

The CLI opens the system browser at `https://axyronatomic.com/core/authorize`. The native client accepts only the exact HTTPS origin `https://axyronatomic.com` for this browser flow; arbitrary HTTPS hosts, embedded credentials, alternate ports, paths, queries, and fragments are rejected. The `core-activate` CLI also pins the Platform API origin to exactly `https://api.axyronatomic.com` and rejects `--platform-url` overrides, preventing authorization codes, PKCE verifiers, or bearer tokens from being sent to an operator-supplied host. The desktop `CorePlatformConnection` applies the same exact-origin restriction to both API and web origins, so `AXYRON_PLATFORM_URL` and `AXYRON_WEB_URL` cannot redirect its OAuth or authenticated requests to another host. The user authenticates to ATOMIC and approves the authorization request. CORE uses a loopback callback, state validation, and PKCE; the bearer token is used only for the activation requests and is not persisted.

The activation client then:
1. Requests a short-lived ATOMIC session using the OAuth authorization code and PKCE verifier.
2. Registers or refreshes the device at `POST /api/core/installations`.
3. Requests a signed lease at `POST /api/core/installations/{installationId}/lease`.
4. Resolves the returned `keyId` against the locally pinned public-key set.
5. Verifies signature, issuer, audience, product, account, plan, device, installation, time claims, and the signed `jti` returned as `leaseId`.
6. Calls the owner-authenticated `GET /api/core/installations/{installationId}/lease/status` and requires the exact `jti` to be registered and active.
7. Persists the lease only after signature and server-registry confirmation both succeed.

Renewal reuses the stored installation ID and requests a fresh lease. The Platform persists each issued lease (including a token hash, never the raw token) and exposes the owner-authenticated status endpoint above. The admin panel can inventory and revoke individual leases through `GET /api/admin/core/leases` and `POST /api/admin/core/leases/{leaseId}/revoke`; revoking an installation also revokes its persisted leases and capability grants. The activation client exposes `check_remote_status(bearer_token=...)`; it verifies the cached signed `jti` against the exact server-side record and clears local lease authority on confirmed revocation or inactive entitlement. It can verify an expired token's signature solely to identify its JTI for renewal, but an expired lease is never accepted as active for local protected actions. Renewal runs this status check before requesting a replacement. An administrator can restore an installation only through `POST /api/admin/core/installations/{installationId}/restore`, with an audit reason and a fresh entitlement/device-limit check; the owner cannot silently re-register an admin-revoked device. Restoration does not reactivate old leases or capability grants, so the client must reconnect for a new lease and permissions must be granted again. Unknown signing keys, invalid signatures, mismatched device/installation claims, unregistered JTI values, and invalid response shapes fail closed.

## Verification and enforcement

1. Resolve `kid` against a locally trusted set of raw 32-byte Ed25519 public keys.
2. Verify the signature before trusting claims.
3. Enforce issuer, audience, product, claim types, timestamp ordering, and installation/device binding.
4. Treat the lease as active through `exp`. After that, accept `offline_grace` only when the Platform is positively classified as unreachable and current time is no later than `offline_until`.
5. Persist `last_seen_at` and reject clock rollback greater than five minutes.
6. Never use the lease to authorize individual cybersecurity actions. Local identity, policy, capability checks, approvals, and audit remain authoritative.

The local service supports required-license mode:
- `license_required: true` and `license_public_keys_path` in `service.json`.
- Startup verifies a cached signed lease before opening the local HTTP listener.
- The runtime re-verifies it before protected task authorization, dispatch revalidation, and in-process catalog submission.
- Missing, invalid, expired, or untrusted leases fail closed.
- The local signed lease supports bounded offline grace only when an authenticated Platform request fails at the transport layer; HTTP authorization, entitlement, installation, or revocation denials do not enter grace. Platform capability grants are cleared whenever the service cannot verify them online.
- `CorePlatformConnection.connect()` validates the newly issued JTI before caching. The desktop GUI runs an authenticated lease-status poll every 15 minutes and before protected NanoGPT inference/resume checkpoints; the poll checks the exact JTI even when the lease has more than six hours remaining. Renewal is requested only when the lease is near expiry or has expired while the subscription remains eligible.
- A status-poll transport failure falls back to the canonical license endpoint to distinguish an outage from an online denial and to apply the signed offline-grace policy. The synchronous local runtime gate still has no Platform bearer token and cannot independently poll. A disconnected process cannot learn about a newly revoked lease until it reconnects; immediate revocation while offline is not guaranteed.

The current encrypted file secret store uses AES-256-GCM and a separate per-user master-key file with restrictive POSIX permissions where supported. It is not native Windows Credential Manager, macOS Keychain, Linux Secret Service, or hardware-backed storage. Do not claim native credential-manager protection.

## Key management and production provisioning

The Ed25519 private key must exist only in the ATOMIC API signing environment (prefer a managed KMS/HSM when available). Never place it in CORE, source control, build artifacts, or client configuration. The API requires these production environment variables:
- `AXYRON_CORE_LICENSE_PRIVATE_KEY`: Ed25519 PKCS#8 PEM private key.
- `AXYRON_CORE_LICENSE_KEY_ID`: immutable key ID matching the public-key file.

The public key must be distributed through a trusted, integrity-protected CORE release/install channel as a JSON map of key IDs to canonical unpadded base64url raw 32-byte public keys. Example shape:

```json
{
  "production-key-id": "BASE64URL_RAW_ED25519_PUBLIC_KEY"
}
```

Do not fetch the public key from the same unauthenticated endpoint that supplies the lease. Rotate by introducing a new `kid`, trusting old and new public keys during a bounded overlap, then removing the retired key only after all leases signed by it have expired including offline grace.

**Current production blocker:** Railway production exposes the expected signing-variable names, but the secret values have deliberately not been read or copied. The configured private key's validity, active `kid`, and correspondence to a public key packaged with CORE have not been verified. Provision or validate the signing key through the approved secret-management flow, independently derive and fingerprint its matching public key, then distribute that public key through the trusted CORE release channel. Do not enable paid entitlements until the key pair, client trust anchor, and end-to-end activation are verified.

## Remaining validation

- Provision the Ed25519 signing key securely in Railway and distribute only its matching public key with CORE.
- Run browser OAuth, device registration, lease issuance, local verification, startup gate, renewal, and revocation end to end against production.
- Add signed public-key distribution and rotation/revocation.
- Integrate native OS credential-manager storage for the master key.
- Add online revocation/status refresh and define account-suspension behavior.
- Run the complete CORE and ATOMIC test suites on supported operating systems.
