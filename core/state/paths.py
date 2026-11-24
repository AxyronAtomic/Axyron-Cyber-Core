"""Platform-specific local state paths for the installed desktop service."""
from __future__ import annotations
import os
import sys
from pathlib import Path

def default_state_db_path() -> Path:
    """Return the OS-native per-user database path without adding dependencies."""
    home = Path.home()
    if sys.platform == "win32":
        root = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
        return root / "Axyron-Core" / "state" / "axyron.sqlite3"
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "Axyron-Core" / "state" / "axyron.sqlite3"
    root = Path(os.environ.get("XDG_STATE_HOME", home / ".local" / "state"))
    return root / "axyron-core" / "state" / "axyron.sqlite3"

def prepare_state_directory(database_path: str | Path) -> Path:
    """Create the parent directory and restrict POSIX access to the current user."""
    path = Path(database_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        path.parent.chmod(0o700)
    return path
