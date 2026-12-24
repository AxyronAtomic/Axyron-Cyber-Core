# Release, signing and verification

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

See `docs/RELEASE.md` for installer and release acceptance. The current scripts install from source into a Python virtual environment. They are not yet self-contained signed Windows, macOS, or Linux installers. Windows Service/launchd integration, native packaging, signing, notarization, update and rollback acceptance remain open.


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

## Signed integrity manifests for native Windows/macOS staging

`scripts/release/build_integrity_manifest.py` can sign either the Debian
application tree (its existing default) or an already staged Python
`site-packages` tree. This is a release-builder operation, not a client
installer operation. The Ed25519 private key must exist only in the protected
release process environment as `AXYRON_RELEASE_MANIFEST_PRIVATE_KEY`.

Example after a trusted native build has installed the exact wheel into its
staging virtual environment:

**Windows PowerShell (run only in the protected release environment):**

```powershell
$StageSite = Join-Path $StageRoot "venv\Lib\site-packages"
$Manifest = Join-Path $StageRoot "share\axyron-core\integrity-manifest.json"
$PublicKey = Join-Path $StageRoot "trust\integrity-public.pem"
& $StagePython scripts/release/build_integrity_manifest.py --root $StageSite --manifest $Manifest --public-key $PublicKey --version $ReleaseVersion --include core --include security --include integrations
if ($LASTEXITCODE -ne 0) { throw "Integrity manifest signing failed" }
```

**macOS (run only in the protected release environment):**

```bash
SITE="$STAGE_ROOT/venv/lib/python3.12/site-packages"
"$STAGE_PYTHON" scripts/release/build_integrity_manifest.py \
  --root "$SITE" \
  --manifest "$STAGE_ROOT/share/axyron-core/integrity-manifest.json" \
  --public-key "$STAGE_ROOT/trust/integrity-public.pem" \
  --version "$RELEASE_VERSION" \
  --include core --include security --include integrations
```

The native installer must place the manifest in a location protected against
the service account and configure `integrity_manifest_path`,
`integrity_public_key_path`, and `integrity_installation_root` together.
The public key is a trust anchor: provision it through the signed installer
and protect it with Windows ACLs or macOS root/admin ownership and permissions.
Do not fetch or generate the private key on customer machines.

This command covers only the explicitly listed application package trees.
It does not cover the Python interpreter, third-party dependencies, native
service executables, installer bootstrap code, or OS configuration. Those
require separately generated inventories and native platform verification.
There is currently no complete MSI/EXE or signed/notarized PKG builder wired
to this command. The examples are the required release-builder integration
contract, not evidence that native installers exist or have passed acceptance.
Windows/macOS remain OPEN until those builders, native signing, trust-anchor
provisioning, runtime config, clean installation, upgrade and adversarial
verification are implemented and accepted.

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

## Production release signing boundary

GitHub Actions is not the production release signer and must not receive the
manifest signing private key. The protected AXYRON Platform publishing
service owns that private key and signs the release manifest after the build
has produced the final artifact hashes. Cyber-Core clients receive only the
matching public key through the installer/bootstrap contract documented
above. CI may validate source changes, but production signing and distribution
remain Platform-side operations.

## Build provenance

Production release provenance must be generated and retained by the AXYRON
Platform publishing service. GitHub Actions is not the production release
signer or publisher. Do not configure the release-manifest private key as an
Actions secret.

## AXYRON Platform public-key delivery to local Cyber-Core

The release-manifest signing private key stays exclusively in the protected
AXYRON Platform API service environment as \`AXYRON_RELEASE_MANIFEST_PRIVATE_KEY\`.
Cyber-Core installers fetch the matching Ed25519 PUBLIC key from
\`https://api.axyronatomic.com/api/core/release/public-key\` over HTTPS. The
endpoint returns only the public key derived by Platform; it never returns
the private key or the separate license-signing key.

Linux, macOS, and Windows installers call
\`scripts/install/provision_release_public_key.py\`. It rejects redirects,
requires the trusted Platform HTTPS hostname, validates the Ed25519 key,
canonicalizes it as PEM, and atomically writes it to the local trust
directory as \`axyron-release-ed25519.pub\`. Installation fails closed if the
endpoint or key is unavailable. The \`verify-release\` CLI command uses this
installed trust anchor by default; \`--public-key\` remains available only as
an explicit override.

The private key is never requested from the client, written to client disk,
embedded in an installer, or distributed to customers. Platform-side signing
uses the private key; local verification uses only the public key.

## Carrera 1 — cierre pendiente: entrega y verificación end-to-end

**Estado: ABIERTA.** La separación de claves y la entrega HTTP de la clave pública ya están implementadas. El endpoint de Platform fue consultado en producción y devolvió la clave pública Ed25519 esperada. Eso confirma la entrega de la clave, pero **no** demuestra todavía que una release real sea firmada por Platform y aceptada por el cliente.

Al retomar esta carrera, continuar directamente con los puntos pendientes siguientes. No repetir los bloques ya completados ni marcar la carrera como cerrada hasta cumplir todos los criterios:

- [ ] **C1.5 — Instalación limpia por sistema operativo:** instalar Cyber-Core desde cero en equipos limpios Linux, Windows y macOS. Confirmar que cada instalador obtiene la clave desde `https://api.axyronatomic.com/api/core/release/public-key`, la valida y la guarda en la ruta de confianza que realmente consulta `verify-release` y el actualizador. Comprobar también rutas personalizadas (por ejemplo, `PREFIX` en Linux) y permisos del archivo. La instalación debe fallar de forma segura si Platform no entrega una clave válida.
- [ ] **C1.6 — Firma de manifiestos desde Platform:** implementar o completar el flujo de publicación/firma en AXYRON Platform para que firme el manifiesto final con `AXYRON_RELEASE_MANIFEST_PRIVATE_KEY` después de fijar los hashes de los artefactos. La clave privada debe permanecer en Railway; no crear un endpoint público de firma sin autenticación/autorización, límites y validación del manifiesto/artefactos. No usar ni reutilizar `AXYRON_CORE_LICENSE_PRIVATE_KEY` ni las claves Cosign para esta firma Ed25519.
- [ ] **C1.7 — Verificación end-to-end del cliente:** obtener una release/manifiesto firmado realmente por Platform y verificarlo en Cyber-Core usando la clave pública provisionada por el instalador, sin pasar manualmente `--public-key`. Confirmar aceptación de manifiesto y artefacto legítimos y rechazo de firma alterada, manifiesto alterado, hash incorrecto, clave ausente o clave incorrecta. Confirmar que el flujo real de actualización consume esa misma trust anchor antes de activar/ejecutar cualquier artefacto.

**Criterio de cierre de Carrera 1:** C1.5, C1.6 y C1.7 completados con evidencia reproducible en los tres sistemas operativos soportados; la clave privada nunca sale de Railway; el cliente valida firma y hash antes de confiar en la release. Hasta entonces, el estado sigue siendo **ABIERTA — pendiente de validación posterior a la instalación**.

**Restricciones al retomar:** no ejecutar tests automatizados ni GitHub Actions sin autorización expresa; no copiar, imprimir ni descargar la clave privada; trabajar directamente sobre `main`.


## Windows SCM service host (implementation status)

The Windows bootstrap registers `AxyronCore` as a demand-start Windows Service
using `core.service.windows_service`. The host registers with the Service
Control Manager, reports lifecycle states, starts the existing CLI service as
a child process, waits for the loopback health endpoint before reporting
RUNNING, and requests a graceful CTRL_BREAK shutdown before a bounded forced
stop. The service runs as the built-in LocalService account; the installer
grants that account read/execute access to the installation prefix. Because
interactive activation and the SCM service have different Windows identities,
the installer defaults the prefix to `%ProgramData%\\Axyron-Core` (or uses an explicitly supplied `PREFIX`) and selects a shared state directory under that prefix via
`AXYRON_CORE_STATE_DIR`, grants the activating user and LocalService access to
that directory, and the SCM child pins the same path explicitly. SCM recovery actions restart the service after unexpected failure, and the host handles both STOP and SHUTDOWN controls. This keeps
the encrypted license state and its key consistent across both processes. It is not
started automatically: activate a valid license first, then run
`sc.exe start AxyronCore`.

The host now rejects non-regular/reparse or oversized config files, non-object JSON, non-loopback binds, disabled licensing, and missing/non-absolute license-keyring or Integrity Guardian paths before starting the child process. This runtime gate complements MSI build-time validation; it is not an operational Windows acceptance result.\n\nThis is a static implementation only. It has not been executed on Windows.
SCM callback ABI, account ACLs, service startup/stop, recovery actions, clean
install/uninstall, and actual health behavior still require Windows 11
acceptance. The installer still bootstraps a managed Python environment from
a source checkout; it is **not** a signed MSI/EXE. Windows integrity-manifest generation and provisioning are now wired into the bootstrap when a release manifest is present and its public key is supplied separately through AXYRON_CORE_INTEGRITY_PUBLIC_KEY_SOURCE. This remains static implementation only and does not complete ARPS acceptance on Windows.


## Windows Integrity Guardian release integration (static; acceptance pending)

The trusted release builder is scripts/release/build_windows_integrity.ps1. Run it
only in the release environment against the exact staged Windows
Lib/site-packages tree, with AXYRON_RELEASE_MANIFEST_PRIVATE_KEY injected by
the release secret manager. It calls build_integrity_manifest.py with the
release version and the core, security, and integrations trees. The
manifest is written to release/windows/integrity-manifest.json; the matching
public key is written separately to release-private/windows-integrity-public.pem.
The private key is never placed in the package or on the client.

For installation, distribute the manifest with the release source/package and
deliver the matching public key independently through an authenticated release
channel. Set AXYRON_CORE_INTEGRITY_PUBLIC_KEY_SOURCE to that delivered PEM file
before running scripts/install/windows.ps1. The installer validates and stages
the manifest and Ed25519 public key with dedicated provisioners, then writes
integrity_manifest_path, integrity_public_key_path, and
integrity_installation_root into service.json. The root is the installed
venv/Lib/site-packages tree. The runtime CLI already constructs
IntegrityGuardian from these fields; startup and runtime checks therefore
cover the declared application packages.

If the manifest is absent and no separate key source is provided, the legacy
bootstrap path continues without Guardian and must not be represented as a
production-protected release. If only one of the two trust inputs is present,
installation fails closed. The trust public key is not trusted merely because
it is bundled beside the manifest.

The manifest builder now sorts file entries before signing, matching the
canonical ordering used by IntegrityManifest.signing_payload(). This fixes a
cross-platform signature-verification mismatch for non-alphabetically ordered
include directories.

Still not accepted: this does not create a signed MSI/EXE, sign the installer
with Authenticode, authenticate the complete package, cover Python runtime or
third-party dependencies, or resolve Windows reparse-point/TOCTOU guarantees.
No Windows PowerShell, builder, installer, SCM, tests, or release process was
executed for this change. Windows 11 acceptance remains mandatory.


### Windows reparse-point handling boundary

The Integrity Guardian now checks visible Windows symlinks, junctions, and
FILE_ATTRIBUTE_REPARSE_POINT attributes. It opens the final manifest, trust
anchor, and protected file with CreateFileW using
FILE_FLAG_OPEN_REPARSE_POINT and rejects reparse/non-regular descriptors.
Intermediate directory traversal is still path-based; a directory substitution
race remains possible between inspection and open. This is a documented
residual risk, not a claim of POSIX dirfd/O_NOFOLLOW parity. Windows-native
adversarial acceptance is still required.


## Windows MSI packaging and Authenticode (implementation; not yet accepted)

The WiX v4 product definition is scripts/release/windows-product.wxs.
The release builder is scripts/release/build_windows_msi.ps1 and requires a
preassembled, release-only Windows payload. The payload must contain the
managed Python runtime, application packages, service.json configured for the
fixed ProgramData\Axyron-Core layout, the signed Integrity Guardian manifest,
its authenticated public key, and the public CORE license keyring. Customer
license state and writable runtime state must not be included.

Build on a trusted Windows release host with WiX v4 and Windows SDK SignTool
installed. Provision the Authenticode publisher certificate in the Local
Machine Personal certificate store and set
AXYRON_WINDOWS_SIGN_CERT_THUMBPRINT to its exact thumbprint. Then invoke:

    .\scripts\release\build_windows_msi.ps1 -PayloadRoot C:\release\axyron-payload -Version 0.1.0

The builder refuses incomplete/unprotected payloads and unsigned output. It
creates an x64 per-machine MSI under dist\windows using the WiX Util extension. The WiX definition assigns LocalService read/execute access to the install root and full access only to the dedicated state directory. It signs the MSI with SHA-256 and
an RFC 3161 timestamp, verifies the signature with SignTool, and checks the
signer thumbprint. Verify independently on Windows:

    .\scripts\release\verify_windows_msi.ps1 -MsiPath .\dist\windows\axyron-core-0.1.0-x64.msi -ExpectedSignerThumbprint $env:AXYRON_WINDOWS_SIGN_CERT_THUMBPRINT

The MSI installs the prepared payload under ProgramData\Axyron-Core and
registers AxyronCore as a demand-start LocalService SCM service. It deliberately
does not start the service during installation; license activation remains a
separate operator action. The existing source bootstrap windows.ps1 is not
replaced by this release MSI flow.

This is a packaging implementation, not production acceptance. WiX compilation,
MSI install/upgrade/rollback/uninstall, LocalService ACL behavior, service
start/stop, license activation, Guardian enforcement, and Windows 11 acceptance
have not been run. Cosign detached signing and inclusion in the release
SHA256SUMS manifest remain required after MSI creation.


### Windows release payload assembly (static implementation; not yet accepted)

The payload builder is scripts/release/build_windows_payload.ps1. It consumes
an already provisioned Windows venv, the service configuration template, the
release-specific signed Integrity Guardian manifest and its separately
authenticated public key, plus the public CORE license keyring. It refuses
reparse points in the staged venv, unsupported/secret-bearing service config
keys, missing application packages, and mismatched manifest version. Before
copying, it invokes the staged Python interpreter and the existing
IntegrityManifest/verify_integrity implementation to verify both Ed25519
signature and every covered package hash against that exact staged
Lib\site-packages tree.

The builder creates a fresh payload directory atomically, writes a restricted
service.json with the MSI's fixed CommonAppDataFolder paths, and copies only
the public license keyring—not customer license state or private signing keys.
It writes release-payload.json with SHA-256 hashes for the manifest, Guardian
public key and license keyring. The MSI builder requires this record, checks
its version/architecture and rechecks all three hashes and the Guardian
manifest/package hashes before invoking WiX.

Example release sequence (run only on the trusted Windows release host):

    .\scripts\release\build_windows_integrity.ps1 -Python C:\stage\venv\Scripts\python.exe -SitePackages C:\stage\venv\Lib\site-packages -Version 0.1.0
    .\scripts\release\build_windows_payload.ps1 -StagedVenv C:\stage\venv -ServiceConfigTemplate C:\release\service-template.json -IntegrityManifest .\release\windows\integrity-manifest.json -IntegrityPublicKey C:\release-private\windows-integrity-public.pem -LicenseKeyring C:\release\core-license-keys.json -Version 0.1.0 -OutputPayload C:\release\axyron-payload
    .\scripts\release\build_windows_msi.ps1 -PayloadRoot C:\release\axyron-payload -Version 0.1.0

This is still static implementation. PowerShell, staged Python verification,
payload assembly, WiX, Authenticode, install/upgrade/rollback/uninstall, SCM,
ACL inheritance and Windows 11 acceptance have not been executed. The staged
venv itself must be provisioned reproducibly by the trusted release process;
this script does not resolve dependencies or create the venv.


The payload builder strips explicit database/outbox paths from the template.
The SCM host supplies AXYRON_CORE_STATE_DIR pointing at the MSI-managed state
directory, so the application's default SQLite stores resolve beneath the
directory with LocalService write permission. The MSI builder independently
restricts service.json to the supported loopback/license/integrity fields and
validates the CommonAppDataFolder paths using the same Windows known-folder
API as the payload builder.


The MSI also applies an explicit ACL to the config directory: LocalService receives read/execute only, while SYSTEM and local Administrators receive full control. This keeps the running service identity from rewriting service.json. This is a static WiX definition; effective inherited ACLs and installer behavior still require Windows 11 verification.


### macOS bootstrap — Integrity Guardian gate (implementation pending release pipeline)

The macOS source bootstrap now requires two release inputs:
AXYRON_CORE_INTEGRITY_MANIFEST_SOURCE and
AXYRON_CORE_INTEGRITY_PUBLIC_KEY_SOURCE. The manifest must be signed for the
exact CPython 3.12 site-packages payload that the installer will install;
the Ed25519 public key must arrive through an independently authenticated
channel. The installer provisions both under its trust directory and writes
the Guardian manifest, key and installation-root paths into service.json.
Missing inputs abort installation.

This is only a fail-closed bootstrap gate. The current macOS script still
resolves dependencies with uv lock and uv sync on the client, so a release
operator must not reuse a manifest across non-identical dependency trees.
A reproducible staged macOS payload, .pkg builder, Developer ID signing,
notarization, and native install/upgrade/uninstall acceptance remain open.


### macOS installer preflight

Before creating the installation layout or provisioning uv/CPython, the macOS
bootstrap requires both the release-signed Integrity Guardian manifest and
the independently authenticated Ed25519 public key to exist as regular,
non-symlink files. Missing or symlinked inputs stop the installer before it
mutates the client runtime. This preflight does not make the current
client-side dependency resolution reproducible: `uv lock`/`uv sync`, a
staged macOS payload, a reviewed lockfile, signed/notarized .pkg packaging,
and native macOS acceptance remain release blockers.



## Signed update channel and staged updater (implementation; integration pending)

The updater now has two separated responsibilities:

- `core.service.updater.UpdateClient.check_for_update(current_version)` checks a
  platform-specific HTTPS channel document, verifies its Ed25519 signature,
  validity window, channel/platform identity and semantic version, then
  verifies the signed release manifest and exact artifact path, SHA-256 and
  size before staging a candidate in a private temporary directory.
- `UpdateClient.apply_update(candidate, root=..., restart_service=...,
  health_check=...)` re-reads the currently active signed release manifest,
  refuses downgrades, verifies the staged candidate again, and delegates
  activation/restart/health-check/rollback to
  `upgrade_release_with_health_check`.

The feed must be signed with the independently protected release publisher
key. The updater requires HTTPS and an explicit hostname allowlist, rejects
cross-host redirects, unsupported platform/channel feeds, expired metadata,
unsafe artifact paths, tampered manifests and artifacts, and versions that are
not newer than the installed release. Checking/downloading and applying are
separate operations: the application must present the candidate to an
authorized administrator and call `apply_update` only after approval. The
library does not silently install an update.

Generate a per-platform feed from a publisher-signed release manifest and its
matching artifact:

```bash
python scripts/release/build_update_feed.py \
  --manifest dist/release-manifest.json \
  --artifact dist/axyron_core-<version>-py3-none-any.whl \
  --private-key /secure/signing/axyron-release-ed25519.pem \
  --channel stable \
  --platform linux-x86_64 \
  --manifest-url https://updates.example.com/releases/<version>/manifest.json \
  --artifact-url https://updates.example.com/releases/<version>/axyron_core.whl \
  --output dist/update-linux-x86_64-stable.json
```

The signing key must be an owner-only Ed25519 PEM file (POSIX mode 0600) and
must remain outside the repository and published artifacts. The builder checks
that the supplied private key matches the release-manifest signature and that
the artifact matches the signed manifest. It writes the feed locally; it does
not upload or publish it. Publish separate feeds for each supported platform
and channel, and provision the matching public key and host allowlist through
an independent trusted installation/configuration channel.

**Not yet end-to-end:** the updater API and feed builder are implemented and
unit-tested, but the service startup, GUI/admin approval screen, periodic
update-check schedule, update endpoint configuration, real publisher key
provisioning and OS-native restart/health callbacks are not yet wired together.
The existing release lifecycle is not yet accepted as a native Windows/macOS
updater. Do not enable unattended installation or claim automatic production
updates until those integrations and per-OS upgrade/rollback acceptance pass.
