"""Platform-specific local state paths for the installed desktop service."""
from __future__ import annotations
import os
import sys
from pathlib import Path

def _state_root() -> Path:
    home = Path.home()
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local")) / "Axyron-Core" / "state"
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "Axyron-Core" / "state"
    return Path(os.environ.get("XDG_STATE_HOME", home / ".local" / "state")) / "axyron-core" / "state"

def default_state_db_path() -> Path:
    """Return the OS-native per-user task-state database path."""
    return _state_root() / "axyron.sqlite3"

def default_identity_db_path() -> Path:
    """Return the separate OS-native per-user identity database path."""
    return _state_root() / "identity.sqlite3"

def default_audit_db_path() -> Path:
    """Return the separate OS-native per-user security audit database path."""
    return _state_root() / "audit.sqlite3"

def prepare_state_directory(database_path: str | Path) -> Path:
    """Create the parent directory and restrict POSIX access to the current user."""
    path = Path(database_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        path.parent.chmod(0o700)
    return path


def default_capability_db_path() -> Path:
    """Return the separate OS-native per-user capability database path."""
    return _state_root() / "capabilities.sqlite3"
