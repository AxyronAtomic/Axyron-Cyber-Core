# Dependency audit baseline

**Tool:** `pip-audit -l` · **Date:** 2026-12-01

## Product dependency surface

Static AST import analysis of `core/`, `security/` and `integrations/` shows
exactly **one third-party runtime dependency**: `cryptography`.

- `pyproject.toml` floor raised `cryptography>=42` → **`cryptography>=49.0.1`**
  (the minimum release fixing PYSEC-2026-3552/3553/3554).
- Installed at audit time: `cryptography 50.0.2` — **no known vulnerabilities**
  remain for the product's runtime dependency set.

## Remaining audit noise

`pip-audit -l` scans the *whole environment*, which on this host includes
Debian-managed system tooling (certifi, pyjwt, requests, pytest, pip, wheel,
configobj, oauthlib, pygments, sqlparse, pyopenssl). None of these are imported
by the product. They are environment maintenance, not release blockers. CI
(`.github/workflows/ci.yml`) installs the product into a clean environment and
audits exactly that set.

## Re-running

```
python -m pip_audit --progress-spinner off -l      # environment (noise-prone)
pip install -e .[dev]                              # product-only env
python -m pip_audit --progress-spinner off -l      # product env: must be clean
```

Gate: the product dependency set must show **0 known vulnerabilities** at any
release tag; a new finding is a release blocker.
