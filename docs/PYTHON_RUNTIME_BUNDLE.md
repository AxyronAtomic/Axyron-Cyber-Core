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
