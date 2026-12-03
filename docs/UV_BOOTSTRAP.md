# Verified uv bootstrap

The Linux, macOS and Windows bootstrap scripts install the pinned uv 0.13.6
release archive directly. They do not execute Astral's remote shell/PowerShell
installer scripts.

## Trust and verification

The release tag `0.13.6` points to commit
`329bf9448afd9f9088d14a4d57fbc61eb454f117`, whose GitHub release metadata
reports a verified commit signature and an immutable release. The SHA-256
values below are the `digest` values returned by the GitHub Releases API for
the exact binary assets; they are pinned in the bootstrap scripts and checked
before any archive member is written to the install directory.

| Target | Release asset | SHA-256 |
|---|---|---|
| Linux x86_64 | `uv-x86_64-unknown-linux-gnu.tar.gz` | `f29c3e94ffabd7e6f3ba521dba169a9b7ec12100bf3257087f0f24f6123f3645` |
| macOS Apple silicon | `uv-aarch64-apple-darwin.tar.gz` | `60fbd5c8a1ed681845eea28d9d622fcde03c51e91a43465b64a1e17db1ed3472` |
| macOS Intel | `uv-x86_64-apple-darwin.tar.gz` | `63ba17fdda55ad1a230d4b37fc6017ffa10c23688c83818bd3bfdf914c652a02` |
| Windows x86_64 | `uv-x86_64-pc-windows-msvc.zip` | `a2a8820d5eea32f08ef467ef3b7f66883a9b076d5737a2fc2fbb5f458d1bb50f` |

Release metadata: https://api.github.com/repos/astral-sh/uv/releases/tags/0.13.6

## Installer behavior

- Linux/macOS download over HTTPS, verify SHA-256, then stream only the exact
  `uv` and `uvx` members to private temporary files before installing them.
- Windows downloads over HTTPS, verifies SHA-256, opens the ZIP without
  extracting arbitrary paths, and stages each executable beside its final
  destination before replacement.
- Unsupported architectures fail closed.
- A digest mismatch or missing expected archive member aborts installation.

## Remaining dependency reproducibility blocker

This bootstrap only pins the package manager binary. It does **not** pin the
application dependency graph. The project still has no committed
`uv.lock`, and the existing install scripts still invoke `uv lock` on the
client before `uv sync`. A release lockfile must be generated and reviewed in
a controlled build environment, committed with the release, and consumed in
locked mode by all installers. Until that is done, dependency resolution is
not reproducible and this work does not close Carrera 2.

## Validation status

Implementation reviewed statically only. The downloaders, archive hashes,
archive members, Windows PowerShell compatibility, macOS/Linux extraction,
and installed binaries have not been executed or tested here.
