"""Axyron Cyber Core server application (VPS multitenant control plane).

This package is deliberately separate from the loopback desktop service in
``core.service.local_api``. The desktop service keeps its loopback-only
invariant; the server application is the public trust boundary and must only
be reached through the reverse proxy.

Execution never happens in the API process. The API persists a durable job and
a separate worker process claims it, revalidates the entitlement and runs the
existing agent engine inside a bounded, non-root, per-job subprocess.
"""
from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.1.0"
