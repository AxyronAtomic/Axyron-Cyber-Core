# AXYRON-CORE Signed License Lease Protocol

## Implementation status

The CORE branch contains:
- Ed25519 compact-JWS lease verification in `core/licensing/lease.py`.
- Encrypted local persistence for device identity, installation ID, lease token, and last verified time in `core/licensing/state.py`.
- Authenticated Platform registration and lease acquisition in `core/licensing/activation.py`. The caller supplies a short-lived Platform bearer token and a locally pinned public-key map. The bearer token is used for requests only and is not persisted.
- Tests for signature verification, persistence, and activation request behavior.

The matching Platform issuer and device-registration endpoints are under a separate, still-open Platform pull request. The signing private key has not been provisioned in production, and the pull requests have not been merged or deployed. Do not enable paid CORE entitlements or advertise production-ready activation yet.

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
| `account_id` | Owning Platform account |
| `installation_id` | Registered installation record |
| `device_id` | Installation-generated stable device UUID |
| `plan_id` | Entitled subscription plan |
| `iat` | Issued-at Unix timestamp |
| `nbf` | Not-before Unix timestamp |
| `exp` | Online lease expiration |
| `offline_until` | Last timestamp at which offline grace may be accepted |

Require `iat <= nbf <= exp <= offline_until` and cap offline grace at 720 hours. Grace is accepted only when the caller positively classifies the Platform as unreachable; an online denial, expired subscription, or revocation must not be treated as a network outage.

## Activation API contract

`CoreLicenseActivationClient` uses the existing HTTPS `PlatformAPIClient` transport with the Platform API root as its base URL:
1. `POST /api/core/installations` with `deviceId`, `deviceName`, `platform`, and `coreVersion`.
2. `POST /api/core/installations/{installationId}/lease` with an empty JSON object.
3. Resolve the returned `keyId` against the locally supplied trusted public keys.
4. Verify the signed lease against this device UUID and returned installation ID.
5. Persist the lease only after successful verification.

Activation and renewal never persist the Platform bearer token. A renewal reuses the stored installation ID and requests a fresh lease. Unknown signing keys, invalid signatures, mismatched device/installation claims, and invalid response shapes fail closed.

## Verification and enforcement

1. Resolve `kid` against a locally trusted set of raw 32-byte Ed25519 public keys.
2. Verify the signature before trusting claims.
3. Enforce issuer, audience, product, claim types, timestamp ordering, and installation/device binding.
4. Treat the lease as active through `exp`. After that, accept `offline_grace` only when the Platform is unreachable and current time is no later than `offline_until`.
5. Persist `last_seen_at` and reject clock rollback greater than five minutes.
6. Never use the lease to authorize individual cybersecurity actions. Local identity, policy, capability checks, approvals, and audit remain authoritative.

**Important limitation:** the current encrypted file secret store uses AES-256-GCM and a separate per-user master-key file. It applies restrictive POSIX permissions where supported, but it is not native Windows Credential Manager, macOS Keychain, or Linux Secret Service storage. It is not hardware-backed. Native credential-manager integration remains required before claiming that level of protection.

The state store exposes explicit verification methods, but the local service startup path does not yet call them or gate engine availability. Production enforcement is therefore not complete.

## Key management

The Ed25519 private key must exist only in the Platform signing environment (prefer a managed KMS/HSM when available). Never place it in CORE, the repository, build artifacts, or client configuration. Ship only public keys through a trusted, integrity-protected release/update channel. Do not fetch a public key from the same unauthenticated endpoint that supplies the lease. Rotate by introducing a new `kid`, trusting old and new public keys during a bounded overlap, then removing the retired key only after all valid leases signed by it have expired including offline grace. Key revocation must fail closed and force reactivation.

## Local service enforcement

The service now supports an explicit license-required mode:
- Programmatic composition passes a `LocalLicenseRuntimeGate` to `serve(..., license_guard=..., require_license=True)`.
- The CLI supports `--require-license --license-public-keys /path/to/core-license-keys.json`.
- The JSON configuration accepts `license_required: true` and `license_public_keys_path`. The path is mandatory when enforcement is enabled.
- The key file maps immutable key IDs to canonical unpadded base64url-encoded raw 32-byte Ed25519 public keys. Duplicate IDs, malformed keys, unknown IDs, and oversized key files are rejected.
- Startup verifies a cached signed lease before opening the local HTTP listener. The runtime re-verifies it before task authorization, dispatch revalidation, and in-process catalog submission. Invalid or expired licenses fail closed and produce an audit denial.
- Health remains available only after successful service startup; an invalid or missing lease prevents the service from starting in required mode.

The key file is a trust anchor. It must be provisioned by a trusted, integrity-protected installer/release process. Do not download it from the same API response as a license lease, accept it from a user session, or embed the Platform private key in CORE. The current repository does not yet implement a signed key-update/rotation channel.

Offline grace is intentionally not enabled by this gate. It currently verifies the cached lease with `platform_unreachable=False`; a failed API request is not sufficient proof of a Platform outage. A future authenticated reachability classifier must distinguish transport failure from an online denial/revocation before grace can be enabled.

The CLI enforcement flag is opt-in for backward compatibility with existing development installations. Production installers must set `license_required: true` and provision the pinned public-key file. The default config remains non-enforcing until the product release process is switched over.

## Remaining work

- Provision and protect the Platform signing private key; configure issuer key ID and public-key trust material.
- Merge and deploy the Platform licensing API only after its test suite and typecheck pass.
- Add signed public-key distribution and rotation/revocation.
- Integrate native OS credential-manager storage for the master key.
- Call cached-lease verification during local service startup and prevent protected engine operations when no valid lease exists.
- Add online revocation/status refresh and define behavior for server-side account suspension.
- Complete installer, upgrade, and customer device-management flows.
- Run the complete CORE and Platform test suites on the supported operating systems before release.
