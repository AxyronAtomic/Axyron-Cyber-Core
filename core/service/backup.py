"""Backup/restore/key-rotation helpers. No secrets exported."""
from __future__ import annotations
import json, shutil, sqlite3, tarfile, os
from datetime import datetime, timezone
from pathlib import Path
from core.state.paths import default_state_db_path, default_identity_db_path, default_audit_db_path, default_capability_db_path, _state_root


def backup_state(out_path: str | Path) -> Path:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    with tarfile.open(tmp, "w:gz") as tf:
        manifest = {"created_at": datetime.now(timezone.utc).isoformat(), "files": []}
        for label, p in {
            "state": default_state_db_path(), "identity": default_identity_db_path(),
            "audit": default_audit_db_path(), "capability": default_capability_db_path(),
        }.items():
            p = Path(p)
            if not p.exists():
                continue
            snap = p.with_suffix(p.suffix + ".baktmp")
            with sqlite3.connect(p) as src, sqlite3.connect(snap) as dst:
                src.backup(dst)
            tf.add(snap, arcname=f"state/{p.name}")
            snap.unlink(missing_ok=True)
            manifest["files"].append(label)
        mpath = out.parent / "manifest.json"
        mpath.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
        tf.add(mpath, arcname="manifest.json")
        mpath.unlink(missing_ok=True)
    tmp.replace(out)
    if os.name == "posix":
        out.chmod(0o600)
    return out


def restore_state(archive_path: str | Path, *, force: bool = False) -> Path:
    root = _state_root()
    root.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        root.chmod(0o700)
    with tarfile.open(archive_path, "r:gz") as tf:
        for m in tf.getmembers():
            if not m.name.startswith("state/") or ".." in m.name:
                continue
            target = root / Path(m.name).name
            if target.exists() and not force:
                raise FileExistsError(f"{target} exists; pass force=True")
            tf.extract(m, root.parent)
            extracted = root.parent / m.name
            if extracted != target:
                extracted.replace(target)
            if os.name == "posix":
                target.chmod(0o600)
    return root
