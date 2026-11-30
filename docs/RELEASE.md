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

## Signing (mandatory before public distribution)

- SHA-256 checksums detect accidental or manifest-relative changes; they do **not** establish publisher authenticity.
- Sign release artifacts and provenance using a protected release key (for example, Sigstore/cosign or OS-native signing).
- Never commit signing private keys, tokens, or signing credentials to this repository or embed them in installers.
- Publish signatures and provenance alongside the checksum manifest.
- Windows installers must pass Authenticode verification; macOS packages/apps must pass Developer ID signing and notarization checks; Linux packages must use a trusted package-signing key.
- Installation/update tooling must verify publisher authenticity before executing or replacing an installed version. Hash-only verification is insufficient for production.
- Do not mark a release as production-ready until signatures verify on each target OS and install/upgrade/rollback have been validated on that OS.

## Supported targets and current status

See `docs/INSTALL_MATRIX.md`. The current scripts install from source into a Python virtual environment. They are not yet self-contained signed Windows, macOS, or Linux installers. Windows Service/launchd integration, native packaging, signing, notarization, update and rollback acceptance remain open.
