# Release baseline (Phase 10)

## Build

Run from any directory inside a checked-out repository:

```bash
bash scripts/release/build_release.sh
```

The script reads the version from `pyproject.toml`, builds the Python wheel and source archive, generates an SBOM and pip-audit report, then writes `dist/SHA256SUMS` and `dist/release-manifest.json`. A failed or incomplete audit is reported as a warning and must be reviewed; it is not a clean security result.

## Verify

```bash
bash scripts/release/verify_installer.sh dist/axyron_core-<version>-py3-none-any.whl dist/SHA256SUMS
```

The verifier requires the artifact to appear in the checksum manifest and validates its hash and archive container. RPM package metadata/signature checks require the target's `rpm` utility. MSI and PKG containers require native signature verification on Windows/macOS.

## Signing (required for production)

- SHA-256 checksums detect accidental or manifest-relative changes; they do **not** establish publisher authenticity.
- Sign release artifacts and provenance using a protected release key (for example, Sigstore/cosign or OS-native signing).
- Never commit signing private keys, tokens, or signing credentials to this repository or embed them in installers.
- Publish signatures and provenance alongside the checksum manifest.
- Windows installers must pass Authenticode verification; macOS packages/apps must pass Developer ID signing and notarization checks; Linux packages must use a trusted package-signing key.
- Installation/update tooling must verify publisher authenticity before executing or replacing an installed version. Hash-only verification is insufficient for production.
- Do not mark a release as production-ready until signatures verify on each target OS and install/upgrade/rollback have been validated on that OS.

### Automated signing during release build

For a production build, `scripts/release/build_release.sh` now requires both
an independently protected Cosign private-key file and its matching
independently provisioned public key. It signs every release artifact after
the final bytes are produced, then immediately verifies each detached
signature. Example (paths are operator-controlled secure files):

```bash
AXYRON_RELEASE_COSIGN_KEY=/secure/signing/axyron-release-cosign.key \
AXYRON_RELEASE_COSIGN_PUBLIC_KEY=/secure/trust/axyron-release-cosign.pub \
  bash scripts/release/build_release.sh
```

The build refuses production mode if either key file or the Cosign executable
is missing. The explicit development-only
`AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=1` switch bypasses mandatory Cosign
signing and must never be used for a production release. The private key is
read by Cosign from the protected path and is not copied into the repository
or release artifacts.

## Fail-closed artifact verification gate

`scripts/release/verify_installer.sh` now requires a valid detached Cosign
signature by default for every supported distributable artifact. It also
checks the SHA-256 manifest and inspects the archive/package structure where
supported. The verifier rejects a missing, symlinked, or invalid signature,
missing public key, or missing Cosign executable. The only bypass is the
explicit local-development setting
`AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=1`; this setting is never valid for
a production distribution.

Example production verification:

```bash
AXYRON_RELEASE_COSIGN_PUBLIC_KEY=/secure/trust/axyron-release-cosign.pub \
  bash scripts/release/verify_installer.sh dist/<artifact> dist/SHA256SUMS
```

For `.msi` and `.pkg`, Cosign verifies the release publisher's detached
signature, but does not replace native Windows Authenticode or macOS
Developer ID/notarization verification. Those OS-native checks remain
separate acceptance requirements under the installer career.

## Detached Cosign signature verification

Production release artifacts are signed by `scripts/release/build_release.sh`
using the protected operator key. The matching public key must be provisioned
independently. The release artifact verifier is fail-closed by default:

```bash
AXYRON_RELEASE_COSIGN_PUBLIC_KEY=/secure/trust/axyron-release-cosign.pub \
  bash scripts/release/verify_installer.sh dist/<artifact> dist/SHA256SUMS
```

The verifier checks the exact artifact digest and detached Cosign signature.
The explicit `AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=1` bypass is only for
local development and is never a production acceptance path. MSI/PKG Cosign
verification does not replace native Authenticode, Developer ID, or
notarization checks, which remain separate OS-specific requirements.

The Debian wrapper `scripts/install/install_verified_deb.sh` runs this
verification before invoking `dpkg -i`, so package maintainer scripts cannot
run before publisher authenticity and checksum verification. The Linux wheel
staging command applies the same ordering before pip receives the wheel.

## Mandatory Cosign gate for Linux wheel staging

`scripts/release/stage_verified_linux.sh` now requires a detached Cosign
signature for the exact wheel before invoking pip. It reads the public key
from `AXYRON_RELEASE_COSIGN_PUBLIC_KEY` or the independently provisioned
`$PREFIX/trust/axyron-release-cosign.pub`, and the signature from
`<wheel>.sig`. Missing, symlinked, or invalid trust material blocks staging.
The existing Ed25519 signed release-manifest and exact SHA-256 checks remain
additional independent checks; neither substitutes for Cosign.

## First-client license keyring bootstrap

The pinned CORE license keyring must be obtained through an independently
authenticated operator channel. Do not package it beside an untrusted release
and do not accept it from an activation response. The provisioning utility
validates every key ID and canonical Ed25519 public-key encoding, writes via
a temporary file, re-validates the copied bytes, and atomically replaces the
destination with owner-only permissions.

Linux, Windows, and macOS installers can provision the keyring when the
operator supplies the trusted source file in `AXYRON_CORE_LICENSE_KEYRING_SOURCE`:

```bash
AXYRON_CORE_LICENSE_KEYRING_SOURCE=/secure/operator-channel/core-license-keys.json \
  bash scripts/install/linux.sh
```

For an already installed client, or on Windows/macOS after dependencies are
available, invoke the same utility with the platform's Python executable:

```bash
python scripts/install/provision_license_keyring.py \
  --source /secure/operator-channel/core-license-keys.json \
  --destination /path/to/axyron-core/trust/core-license-keys.json
```

After provisioning, activate using the existing `core-activate` command.
This implements the local bootstrap mechanism; it does not claim that the
publisher has supplied or independently authenticated a real customer keyring.

## Supported targets and current status

See `docs/INSTALL_MATRIX.md`. The current scripts install from source into a Python virtual environment. They are not yet self-contained signed Windows, macOS, or Linux installers. Windows Service/launchd integration, native packaging, signing, notarization, update and rollback acceptance remain open.


## Update metadata verification boundary

`core.service.update.ReleaseManifest` now supports Ed25519 publisher-signature
verification. The signature is standard base64 over the canonical UTF-8 JSON
payload containing the release version and each artifact's exact declared path
and SHA-256 digest. The canonical payload sorts artifact entries by path and
uses sorted JSON keys with compact separators. Per-artifact signatures are not
used as a substitute for the manifest signature.

Before trusting an update, the caller must:

1. Load a trusted Ed25519 public key from an independently protected,
   out-of-band trust source (never from the downloaded release itself).
2. Require `manifest.verify_signature(trusted_public_key)` to return true.
3. Require `manifest.verify_sha256(artifact_path)` to return true for the
   exact artifact path declared in the signed manifest.
4. Reject missing keys, missing/invalid signatures, path mismatches, hash
   mismatches, malformed manifests, and unsupported artifact formats.

This is a verification primitive, **not an automatic updater**. It does not
fetch release metadata or binaries, extract archives, replace installed files,
restart services, run health checks, or perform rollback. No production update
flow should be enabled until a publisher key has been provisioned securely and
platform-specific staged install/rollback behavior has been implemented and
validated. The repository does not contain a release private key or a baked-in
trusted public key.


## Local release activation safeguards

The local lifecycle helper now requires a trusted Ed25519 publisher public key
before it stages a release. It validates the signed manifest and artifact hash
before changing the active pointer, copies the artifact into a temporary
directory, rechecks the staged bytes, and only then switches the `current`
symlink. Existing version directories are never overwritten. The former
managed `current` target is retained as `previous`, and rollback switches
`current` back to that managed target.

The CLI verification command now requires the independently provisioned key:

```bash
axyron-core verify-release --manifest dist/release-manifest.json \
  --artifact dist/axyron_core-<version>-py3-none-any.whl \
  --public-key /secure/path/axyron-release-ed25519.pub
```

The public-key file must contain either PEM-encoded Ed25519 public-key bytes
or the 32 raw Ed25519 public-key bytes. Protect its provenance and integrity;
do not download the key from the same release location as the manifest.

**Important remaining boundary:** lifecycle activation stores the verified
artifact; it does not unpack/install the wheel, migrate data, stop/start the
OS service, perform an application health check, or automatically invoke
rollback after a failed health check. The symlink activation helper is not a
Windows installer. These are still required before describing updates as
end-to-end or enabling unattended production updates.


## Health-checked upgrade primitive

For an existing managed installation, the lifecycle module exposes
`upgrade_release_with_health_check(..., restart_service=..., health_check=...)`.
It refuses to run unless `current` points to an existing release managed
beneath the configured release root. After signature/hash verification and
staged activation, it calls the injected service-restart callback and then the
bounded health-check callback. If restart or health verification fails, it
restores the previous release pointer and requests another restart so the old
version is loaded. If rollback or the recovery restart cannot be confirmed, the
helper raises an explicit operator-intervention error.

Both callbacks are intentionally injected by the host integration. The
restart callback must synchronously request a service restart; the health
callback must check the actual running application, its local health endpoint,
and expected application version. A successful process-launch command alone
is not a health check. The repository does not yet provide these OS-specific
callbacks or wire them into the Linux/macOS/Windows installers. Therefore this
is a safer reusable rollback primitive, not yet a complete unattended updater.


Manual recovery for a managed release root:

```bash
axyron-core rollback-release --root /path/to/axyron-core/releases-root
```

The command changes the managed release pointers only; it does not restart the
service. The operator must restart the service using the platform's service
manager and verify the local health endpoint and expected version. A failed
health-checked upgrade restores the old current pointer and clears the
automatic rollback slot so the failed release cannot accidentally become the
next rollback target.

## Linux systemd restart and health verification primitive

The Linux user-service integration now exposes
`axyron-core systemd-restart-check`. It requests a restart through
`systemctl --user`, then polls the loopback `/health` endpoint for a bounded
period and confirms that the systemd unit is active. The health response
includes the installed Python distribution version; callers may pass
`--expected-version` to reject a healthy response from an unexpected version.
A source-tree run without installed package metadata reports version
`unknown`, which intentionally fails an explicit version assertion.

This is an operational restart-and-health command, not yet an updater
integration. The current signed lifecycle stores a verified artifact in its
managed release directory but does not install/extract that artifact into the
virtual environment used by the systemd unit. Therefore the restart command
must not be represented as completing a signed upgrade or automatic rollback.
The lifecycle callbacks still need a deployment layout that installs each
verified release into an isolated runtime and switches the service to that
runtime before the callbacks can safely orchestrate a real update.


## Isolated Linux runtime staging

The Linux release staging command is:

```bash
bash scripts/release/stage_verified_linux.sh dist/release-manifest.json dist/axyron_core-<version>-py3-none-any.whl
```

It requires the existing installation CLI and an independently provisioned
Ed25519 publisher public key at
`$PREFIX/trust/axyron-release-ed25519.pub` (override with
`AXYRON_RELEASE_PUBLIC_KEY`). It verifies the signed manifest and exact wheel
digest before invoking pip, creates a fresh version-specific virtual
environment beneath `$PREFIX/runtimes/<version>/venv`, installs the wheel,
checks that the installed distribution version matches the signed manifest,
and runs the package runtime check. Existing version directories are never
overwritten.

This is **staging only**: it does not change the systemd unit, switch the live
service, migrate user data, restart the service, or claim that the staged
runtime is production-ready. The currently installed `$PREFIX/venv` remains
the active runtime. Activation must be implemented as a separate guarded
operation with a known-good rollback target and a real service health check.

## Protected signing key requirement

The release script checks `AXYRON_RELEASE_MANIFEST_PRIVATE_KEY` before
installing build dependencies or deleting prior output. It must parse as an
Ed25519 private key and is used only to sign the release manifest. It is
separate from `AXYRON_CORE_LICENSE_PRIVATE_KEY`, which belongs exclusively to
AXYRON Platform/Railway for customer license issuance and must never be added
to Cyber-Core or its GitHub Actions secrets. The release key is read only
from the process environment; it is never printed, written to the repository,
or included in the artifact. The generated signature is verified locally
with the corresponding public key before the manifest is written.

Unsigned development artifacts require the explicit opt-in
`AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=1`. This flag is not a production
release mode and must never be used to claim a shippable signed release.

## GitHub Actions signed release worker (1.2)

The existing `.github/workflows/ci.yml` contains a dedicated
`release-signed` job. It runs only for pushed version tags matching
`v*`, and only after the existing test and Linux/macOS/Windows installer
jobs succeed. Ordinary branch pushes and pull requests do not receive
production signing credentials and do not run this signing job.

Configure these repository or organization Actions secrets before creating a
production version tag:

- `AXYRON_RELEASE_MANIFEST_PRIVATE_KEY`: a dedicated Ed25519 PEM key used
  only to sign the release manifest. It must not be the CORE license key.
- `AXYRON_RELEASE_COSIGN_PRIVATE_KEY`: the Cosign private-key file contents
  (including any required encrypted-key passphrase handling supported by the
  installed Cosign version).
- `AXYRON_RELEASE_COSIGN_PUBLIC_KEY`: the matching Cosign public-key file
  contents.
- `AXYRON_RELEASE_COSIGN_PASSWORD`: optional passphrase when the Cosign
  private key is encrypted; omit it for an unencrypted protected key.

The worker fails closed if any required release-signing secret is missing.
It writes Cosign key material only to permission-restricted files under the
ephemeral runner temporary directory, passes the dedicated release-manifest
key only through the process environment, builds the release with
`scripts/release/build_release.sh`,
then verifies every distributable artifact with
`scripts/release/verify_installer.sh` before uploading the signed bundle as
a workflow artifact. Temporary Cosign key files are removed in an
always-run cleanup step.

The job does not create a GitHub Release or publish to a package registry; it
stores a 90-day workflow artifact for operator review and controlled
distribution. A tag-triggered workflow execution is still required to prove
that the configured secrets, Cosign installation, build, signing, verification
and artifact upload work together. No real signing run is claimed by this
documentation change. Keep signing secrets limited to trusted repository
administrators and protect production tags with repository rulesets.

## SLSA build provenance (GitHub artifact attestations)

The existing tag-triggered `release-signed` worker generates GitHub build
provenance attestations for the complete `dist/**` release output after
artifact signatures and hashes have been verified. The job uses the
workflow's OIDC identity and the minimum required permissions
(`id-token: write`, `attestations: write`, and `contents: read`); no
additional long-lived signing key is introduced for provenance.

Before uploading the release bundle, the worker verifies each distributable
artifact's attestation against the repository identity with:

```bash
gh attestation verify <artifact> --repo <owner/repository>
```

This is the provenance-generation and verification path for item 1.3. It is
not considered operationally closed until a version-tag release completes
and the resulting attestations are independently verified. The workflow has
not been run as part of this change.


## AXYRON Platform release-key delivery to local Cyber-Core

The release-manifest signing private key stays exclusively in the protected
AXYRON Platform publishing service. Cyber-Core installers accept only the
matching Ed25519 PUBLIC key through the
`AXYRON_RELEASE_PUBLIC_KEY_PEM` environment variable supplied by that
trusted platform-side installer/bootstrap process.

Linux, macOS, and Windows installers call
`scripts/install/provision_release_public_key.py`. It rejects non-Ed25519
keys, canonicalizes the public key as PEM, and atomically writes it to the
local trust directory as `axyron-release-ed25519.pub`. The Linux/macOS
default is `$PREFIX/trust/axyron-release-ed25519.pub`; Windows uses
`%LOCALAPPDATA%\\Axyron-Core\\trust\\axyron-release-ed25519.pub`.
The Linux signed-wheel staging flow already reads this trust-anchor path.
The public key is not secret; the private key is never accepted by this
provisioner, written to disk on the client, embedded in an installer, or
distributed to customers.

Platform-side delivery contract:

1. Keep the Ed25519 private key only in the protected AXYRON Platform release
   signing service.
2. Derive its matching Ed25519 public key and provide the PEM public-key
   value to the installer/bootstrap process as
   `AXYRON_RELEASE_PUBLIC_KEY_PEM`.
3. Do not send the private key, license-signing key, or Cosign private key.
4. If the variable is absent, installation emits a warning and release
   verification remains unavailable; do not enable production updates until
   the trust anchor has been provisioned and a signed manifest verifies.

This change implements the Cyber-Core receiver and local trust-anchor
provisioning. It does not create the Platform API/secret configuration or
prove a live end-to-end delivery; those must be configured and verified on
the AXYRON Platform side.
