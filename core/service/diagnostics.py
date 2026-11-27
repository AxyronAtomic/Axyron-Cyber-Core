"""Local diagnostics: payload-free, no secrets."""
from __future__ import annotations

import json
import os
import platform
import sys
from pathlib import Path
from core.state.paths import default_state_db_path, default_identity_db_path, default_audit_db_path, default_capability_db_path


def collect_diagnostics() -> dict:
    paths = {
        "state_db": str(default_state_db_path()),
        "identity_db": str(default_identity_db_path()),
        "audit_db": str(default_audit_db_path()),
        "capability_db": str(default_capability_db_path()),
    }
    exists = {k: Path(v).exists() for k, v in paths.items()}
    return {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "pid": os.getpid(),
        "uid": os.getuid() if hasattr(os, "getuid") else None,
        "cwd": os.getcwd(),
        "paths": paths,
        "exists": exists,
    }


def render_diagnostics_json() -> str:
    return json.dumps(collect_diagnostics(), indent=2, sort_keys=True)
