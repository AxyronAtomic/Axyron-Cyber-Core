"""Platform-specific local state paths for the installed desktop service."""
from __future__ import annotations

import os
import sys
from pathlib import Path


def _state_root() -> Path:
    # Installers may select a protected shared state directory when the
    # Windows SCM service and interactive activation run under different SIDs.
    configured = os.environ.get("AXYRON_CORE_STATE_DIR")
    if configured:
        candidate = Path(configured).expanduser()
        if not candidate.is_absolute():
            raise ValueError("AXYRON_CORE_STATE_DIR must be an absolute path")
        return candidate
    home = Path.home()
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local")) / "Axyron-Core" / "state"
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "Axyron-Core" / "state"
    return Path(os.environ.get("XDG_STATE_HOME", home / ".local" / "state")) / "axyron-core" / "state"


def prepare_state_directory(database_path: str | Path) -> Path:
    """Create the parent directory and restrict POSIX access to the current user."""
    path = Path(database_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        path.parent.chmod(0o700)
    return path


def default_state_db_path() -> Path:
    """Return the OS-native per-user task-state database path."""
    return _state_root() / "axyron.sqlite3"


def default_identity_db_path() -> Path:
    """Return the separate OS-native per-user identity database path."""
    return _state_root() / "identity.sqlite3"


def default_evidence_db_path() -> Path:
    """Return the OS-native per-user evidence database path."""
    return _state_root() / "evidence.sqlite3"


def default_memory_db_path() -> Path:
    """Return the OS-native per-user operational-memory database path."""
    return _state_root() / "operational_memory.sqlite3"


def default_audit_db_path() -> Path:
    """Return the separate OS-native per-user security audit database path."""
    return _state_root() / "audit.sqlite3"


def default_capability_db_path() -> Path:
    """Return the separate OS-native per-user capability database path."""
    return _state_root() / "capabilities.sqlite3"


def default_tool_permission_db_path() -> Path:
    """Return the separate OS-native per-user tool-permission database path."""
    return _state_root() / "tool_permissions.sqlite3"


def default_secrets_db_path() -> Path:
    """Return the separate OS-native per-user encrypted secrets database path."""
    return _state_root() / "secrets.sqlite3"


def default_secret_key_path() -> Path:
    """Return the separate OS-native per-user secret master key path."""
    return _state_root() / "secrets.key"


def default_arps_db_path() -> Path:
    """Return the separate OS-native per-user ARPS state database path."""
    return _state_root() / "arps.sqlite3"
