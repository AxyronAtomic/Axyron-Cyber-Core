# Release baseline (Phase 10)

## Build
```bash
bash scripts/release/build_release.sh
```
Produces `dist/` wheel/sdist, `SHA256SUMS`, SBOM, pip-audit JSON.

## Verification
```bash
axyron-core verify-release --manifest release-manifest.json --artifact dist/axyron_core-<ver>-py3-none-any.whl
```

## Signing (required for production, not auto-completed here)
- Sign artifacts with Sigstore/cosign or OS-native signing.
- Publish signature/provenance alongside SHA256SUMS.
- Installer/update must verify signature before install.

## Supported targets
See `docs/SUPPORTED_PLATFORMS.md`. Artifacts are Python packages; OS-native installers and runtime bundling remain open.
