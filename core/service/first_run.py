"""Explicit first-run initialization; no secrets generated beyond operator bootstrap."""
from __future__ import annotations
import json, os
from pathlib import Path
from core.state.paths import _state_root, prepare_state_directory

DEFAULT_CONFIG = {
    "port": 8765,
    "state_db": None,
    "identity_db": None,
    "audit_db": None,
    "capability_db": None,
}


def config_path() -> Path:
    home = Path.home()
    if os.name == "nt":
        base = Path(os.environ.get("APPDATA", home / "AppData/Roaming")) / "Axyron-Core"
    elif sys.platform == "darwin":
        base = home / "Library" / "Application Support" / "Axyron-Core"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config")) / "axyron-core"
    return base / "config.json"


import sys

def init_local_service(*, port: int = 8765, force: bool = False) -> Path:
    p = config_path()
    if p.exists() and not force:
        return p
    p.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        p.parent.chmod(0o700)
    cfg = dict(DEFAULT_CONFIG)
    cfg["port"] = port
    p.write_text(json.dumps(cfg, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if os.name == "posix":
        p.chmod(0o600)
    # ensure state root exists with protected perms
    sr = _state_root()
    sr.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        sr.chmod(0o700)
    return p
