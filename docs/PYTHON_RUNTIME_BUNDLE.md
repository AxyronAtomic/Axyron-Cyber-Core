# Linux embedded Python runtime bundle contract

The Debian package builder accepts only a prebuilt, relocatable CPython 3.12
runtime bundle supplied through `AXYRON_PYTHON_RUNTIME_DIR`. It intentionally
fails closed when the bundle is absent; it never substitutes the host Python,
downloads a runtime during installation, or trusts the host's
`python3-cryptography` package.

## Required input layout

```text
runtime-bundle/
  bin/
    python3.12
  lib/
    python3.12/
      ...
```

The bundle must:
- be built for the same native architecture as the Debian package build host;
- be relocatable after copying under `/opt/axyron-core/runtime`;
- contain CPython 3.12 and `cryptography >= 49.0.1` in its own import path;
- include every runtime shared library required by that interpreter and its
  extensions, subject only to explicitly declared OS ABI dependencies;
- contain no private signing keys, license secrets, or operator credentials.

The builder checks the interpreter version, verifies that its resolved binary
stays inside the supplied bundle, imports cryptography, checks its declared
version, and rejects cross-architecture packaging. The runtime itself must
still be sourced from a trusted, pinned upstream artifact and independently
verified by SHA-256/signature before it is passed to the builder.

## Build interface

```bash
AXYRON_PYTHON_RUNTIME_DIR=/secure/build-inputs/cpython-3.12-runtime \
  bash scripts/release/build_deb.sh 0.1.0 amd64
```

This contract is not a runtime downloader or runtime producer. The trusted
runtime acquisition, pinning, reproducible assembly, ABI audit, Cosign
signature, and clean-machine acceptance are still open. A package produced
from an unverified bundle is not a production release.


## Pinned Linux x86_64 acquisition

`scripts/release/fetch_python_runtime_linux_amd64.sh` prepares the first
supported runtime bundle without requiring Python 3.12 on the destination
machine. It is a build-time tool and must be run on a Linux x86_64 build host.

Pinned CPython source artifact:
- Project: `astral-sh/python-build-standalone`
- Immutable release tag: `20261201`
- Distribution: CPython `3.12.16`, `x86_64-unknown-linux-gnu`, `install_only`
- SHA-256:
  `ed82eead6b80ced86c75b6c7ecaa204e2dc4cb5b780eea0475f68414595afe55`

The acquisition tool validates the archive digest before extraction, rejects
unexpected archive roots and unsafe paths, and uses Python 3.12's tar data
filter. Before assembling the bundle, it materializes safe relative file
symlinks as independent regular-file copies so the current signed integrity
manifest can inventory every runtime pathname without following links at
installation time. Absolute, escaping, unresolved, directory and special-file
symlinks are rejected; if the upstream runtime contains one, acquisition stops
and the bundle format must be extended deliberately rather than silently
omitting that path. It then fetches fixed versions of the runtime wheels:
- `cryptography==51.0.0`
- `cffi==2.0.0`
- `pycparser==2.23`

For each wheel, it reads the SHA-256 published in the corresponding PyPI
release JSON over HTTPS, downloads only the exact named wheel from
`files.pythonhosted.org`, checks the digest, and installs the verified
wheelhouse offline into the embedded runtime. It validates imports and
installed versions before returning the bundle.

Run:

```bash
bash scripts/release/fetch_python_runtime_linux_amd64.sh
AXYRON_PYTHON_RUNTIME_DIR="$PWD/dist/runtime/python-3.12.16-linux-x86_64" \
  bash scripts/release/build_deb.sh 0.1.0 amd64
```

The first command only prepares the runtime; it does not build or sign a
package. It does not replace independent publisher-signature verification
of the upstream release or package. The CPython archive is pinned by digest;
the upstream release tag is reported as GitHub-verified, but production
acceptance still requires validating provenance/attestation and the complete
runtime on the declared minimum Linux distributions. This script covers
Linux x86_64 only; other architectures need separate pinned artifacts and
wheel selection.


## Cross-platform installer runtime (managed, per installation)

The Linux, macOS, and Windows bootstrap scripts now install the verified
standalone uv binary first, then ask uv to provision CPython `3.12.16` with
`--managed-python` into `$PREFIX/python` (or the Windows equivalent
`%LOCALAPPDATA%\Axyron-Core\python`). They create the application virtual
environment from that exact managed interpreter and use the environment's
Python for subsequent provisioning/configuration steps. The scripts no longer
invoke `python` or `python3` from the target machine before bootstrapping.

This is a per-installation managed runtime downloaded by uv, not a runtime
embedded inside a signed MSI/EXE/PKG or the generic shell bootstrap itself.
The target still needs network access to the upstream Python distribution
when provisioning. The runtime is pinned to CPython `3.12.16`; uv's
managed-Python selection is explicitly required so a system interpreter is not
silently substituted. Clean-machine execution, supported OS/architecture
coverage, runtime download integrity behavior, upgrade/rollback and removal
remain unverified release gates. The separate Debian `.deb` runtime-bundle
builder remains its own Linux x86_64 packaging path.


## Installer lockfile enforcement

The Linux, macOS, and Windows bootstrap scripts no longer run `uv lock` on
customer machines. They require a committed, regular `uv.lock` and use
`uv sync --locked`; Linux/macOS reject symlinks and Windows rejects reparse
points. `uv.lock` is committed in the current repository revision, and CI checks that
`uv sync --locked` inputs remain reproducible. That repository-level check does
not by itself prove that every target platform has a compatible wheel set or
that a clean customer machine can provision and run the environment. Release
acceptance still requires native clean-machine installation, dependency and
runtime integrity verification, and upgrade/rollback/removal validation.
