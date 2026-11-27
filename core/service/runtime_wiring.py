"""Explicit, fail-closed wiring helpers for installed service composition."""
from __future__ import annotations
from pathlib import Path
from core.service.local_api import initialize_local_security_runtime


def load_runtime_from_paths(*, identity_db: str | Path, capability_db: str | Path, audit_db: str | Path):
    return initialize_local_security_runtime(identity_db=identity_db, capability_db=capability_db, audit_db=audit_db)
