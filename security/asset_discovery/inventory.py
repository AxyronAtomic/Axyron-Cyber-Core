"""Append-only SQLite inventory observations with integrity verification."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import sqlite3
from pathlib import Path
from threading import RLock
from uuid import uuid4

_MAX_RESULT_BYTES = 65536


@dataclass(frozen=True, slots=True)
class AssetChange:
    target: str
    status: str
    baseline_observation_id: str | None
    added_fields: tuple[str, ...]
    changed_fields: tuple[str, ...]

def _field_changes(previous: object, current: object, prefix: str = "") -> tuple[list[str], list[str]]:
    """Compare JSON-compatible values without inferring removals from partial snapshots."""
    added: list[str] = []
    changed: list[str] = []
    if isinstance(previous, dict) and isinstance(current, dict):
        for key in sorted(current):
            path = f"{prefix}.{key}" if prefix else str(key)
            if key not in previous:
                added.append(path)
            elif previous[key] != current[key]:
                if isinstance(previous[key], dict) and isinstance(current[key], dict):
                    nested_added, nested_changed = _field_changes(previous[key], current[key], path)
                    added.extend(nested_added)
                    changed.extend(nested_changed)
                else:
                    changed.append(path)
    elif previous != current:
        changed.append(prefix or "$")
    return added, changed

@dataclass(frozen=True, slots=True)
class AssetObservation:
    observation_id: str
    task_id: str
    principal_id: str
    target: str
    result: dict[str, object]
    observed_at: datetime
    previous_digest: str
    digest: str

class SQLiteAssetInventoryStore:
    """Durable, append-only asset observations; never executes discovery itself."""
    def __init__(self, path: str | Path, *, timeout_seconds: float = 5.0) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._closed = False
        self._db = sqlite3.connect(self.path, timeout=timeout_seconds,
                                   isolation_level=None, check_same_thread=False)
        try:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("PRAGMA busy_timeout=5000")
            self._db.execute("""CREATE TABLE IF NOT EXISTS asset_observations (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                observation_id TEXT NOT NULL UNIQUE,
                task_id TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                target TEXT NOT NULL,
                result_json TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                previous_digest TEXT NOT NULL,
                digest TEXT NOT NULL UNIQUE
            )""")
            self._db.execute("CREATE INDEX IF NOT EXISTS idx_asset_target ON asset_observations(target, sequence)")
            try:
                self.path.chmod(0o600)
            except OSError:
                pass
        except Exception:
            self._db.close()
            self._closed = True
            raise

    def _ensure_open(self):
        if self._closed:
            raise RuntimeError("asset inventory store is closed")

    @staticmethod
    def _canonical(result: dict[str, object]) -> str:
        if not isinstance(result, dict):
            raise TypeError("inventory result must be a dictionary")
        encoded = json.dumps(result, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False, allow_nan=False)
        if len(encoded.encode("utf-8")) > _MAX_RESULT_BYTES:
            raise ValueError("inventory result exceeds 64 KiB")
        return encoded

    @staticmethod
    def _digest(observation_id, task_id, principal_id, target, result_json,
                observed_at, previous_digest) -> str:
        payload = {"observation_id": observation_id, "task_id": task_id,
                   "principal_id": principal_id, "target": target,
                   "result_json": result_json, "observed_at": observed_at,
                   "previous_digest": previous_digest}
        data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        return sha256(b"axyron-asset-observation-v1\0" + data).hexdigest()

    def append(self, *, task_id: str, principal_id: str, target: str,
               result: dict[str, object]) -> AssetObservation:
        for name, value in (("task_id", task_id), ("principal_id", principal_id), ("target", target)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} is required")
        encoded = self._canonical(result)
        observed_at = datetime.now(timezone.utc)
        observation_id = str(uuid4())
        with self._lock:
            self._ensure_open()
            self._db.execute("BEGIN IMMEDIATE")
            try:
                previous = self._db.execute(
                    "SELECT digest FROM asset_observations ORDER BY sequence DESC LIMIT 1"
                ).fetchone()
                previous_digest = previous[0] if previous else ""
                digest = self._digest(observation_id, task_id, principal_id, target,
                                      encoded, observed_at.isoformat(), previous_digest)
                self._db.execute("""INSERT INTO asset_observations
                    (observation_id,task_id,principal_id,target,result_json,observed_at,previous_digest,digest)
                    VALUES(?,?,?,?,?,?,?,?)""",
                    (observation_id, task_id, principal_id, target, encoded,
                     observed_at.isoformat(), previous_digest, digest))
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return AssetObservation(observation_id, task_id, principal_id, target,
                                json.loads(encoded), observed_at, previous_digest, digest)


    def compare_latest(self, target: str, current: dict[str, object]) -> AssetChange:
        """Compare with latest observation. Missing fields are not treated as removals."""
        encoded = self._canonical(current)
        with self._lock:
            self._ensure_open()
            row = self._db.execute("""SELECT observation_id,result_json
                FROM asset_observations WHERE target=? ORDER BY sequence DESC LIMIT 1""",
                (target,)).fetchone()
        if row is None:
            return AssetChange(target, "new", None, tuple(sorted(current)), ())
        previous = json.loads(row[1])
        added, changed = _field_changes(previous, json.loads(encoded))
        status = "changed" if added or changed else "unchanged"
        return AssetChange(target, status, row[0], tuple(added), tuple(changed))

    def append_with_change(
        self, *, task_id: str, principal_id: str, target: str,
        result: dict[str, object],
    ) -> tuple[AssetChange, AssetObservation]:
        """Atomically compare and append an observation for one exact target.

        BEGIN IMMEDIATE serializes competing writers before the baseline is read,
        so concurrent runs cannot both classify the same first observation as new.
        """
        for name, value in (("task_id", task_id), ("principal_id", principal_id), ("target", target)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} is required")
        encoded = self._canonical(result)
        observed_at = datetime.now(timezone.utc)
        observation_id = str(uuid4())
        with self._lock:
            self._ensure_open()
            self._db.execute("BEGIN IMMEDIATE")
            try:
                baseline = self._db.execute(
                    """SELECT observation_id,result_json FROM asset_observations
                       WHERE target=? ORDER BY sequence DESC LIMIT 1""",
                    (target,),
                ).fetchone()
                if baseline is None:
                    change = AssetChange(
                        target, "new", None, tuple(sorted(result)), ()
                    )
                else:
                    previous = json.loads(baseline[1])
                    added, changed = _field_changes(previous, json.loads(encoded))
                    change = AssetChange(
                        target, "changed" if added or changed else "unchanged",
                        baseline[0], tuple(added), tuple(changed),
                    )
                previous_row = self._db.execute(
                    "SELECT digest FROM asset_observations ORDER BY sequence DESC LIMIT 1"
                ).fetchone()
                previous_digest = previous_row[0] if previous_row else ""
                digest = self._digest(
                    observation_id, task_id, principal_id, target, encoded,
                    observed_at.isoformat(), previous_digest,
                )
                self._db.execute(
                    """INSERT INTO asset_observations
                       (observation_id,task_id,principal_id,target,result_json,
                        observed_at,previous_digest,digest)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (observation_id, task_id, principal_id, target, encoded,
                     observed_at.isoformat(), previous_digest, digest),
                )
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        observation = AssetObservation(
            observation_id, task_id, principal_id, target, json.loads(encoded),
            observed_at, previous_digest, digest,
        )
        return change, observation

    def list_for_target(self, target: str) -> tuple[AssetObservation, ...]:
        with self._lock:
            self._ensure_open()
            rows = self._db.execute("""SELECT observation_id,task_id,principal_id,target,
                result_json,observed_at,previous_digest,digest FROM asset_observations
                WHERE target=? ORDER BY sequence""", (target,)).fetchall()
        return tuple(AssetObservation(r[0],r[1],r[2],r[3],json.loads(r[4]),
                                      datetime.fromisoformat(r[5]),r[6],r[7]) for r in rows)

    def list_for_task(self, task_id: str) -> tuple[AssetObservation, ...]:
        with self._lock:
            self._ensure_open()
            rows = self._db.execute("""SELECT observation_id,task_id,principal_id,target,
                result_json,observed_at,previous_digest,digest FROM asset_observations
                WHERE task_id=? ORDER BY sequence""", (task_id,)).fetchall()
        return tuple(AssetObservation(r[0],r[1],r[2],r[3],json.loads(r[4]),
                                      datetime.fromisoformat(r[5]),r[6],r[7]) for r in rows)


    def latest_for_target(self, target: str) -> AssetObservation | None:
        """Return the most recent observation for one exact target."""
        with self._lock:
            self._ensure_open()
            row = self._db.execute("""SELECT observation_id,task_id,principal_id,target,
                result_json,observed_at,previous_digest,digest FROM asset_observations
                WHERE target=? ORDER BY sequence DESC LIMIT 1""", (target,)).fetchone()
        if row is None:
            return None
        return AssetObservation(row[0], row[1], row[2], row[3], json.loads(row[4]),
                                datetime.fromisoformat(row[5]), row[6], row[7])

    def list_targets(self) -> tuple[str, ...]:
        """List targets with at least one recorded observation."""
        with self._lock:
            self._ensure_open()
            rows = self._db.execute(
                "SELECT DISTINCT target FROM asset_observations ORDER BY target"
            ).fetchall()
        return tuple(row[0] for row in rows)

    def latest_inventory(self) -> tuple[AssetObservation, ...]:
        """Return one latest observation per target, ordered by target."""
        with self._lock:
            self._ensure_open()
            rows = self._db.execute("""SELECT o.observation_id,o.task_id,o.principal_id,
                o.target,o.result_json,o.observed_at,o.previous_digest,o.digest
                FROM asset_observations o
                JOIN (SELECT target,MAX(sequence) AS max_sequence
                      FROM asset_observations GROUP BY target) latest
                ON o.target=latest.target AND o.sequence=latest.max_sequence
                ORDER BY o.target""").fetchall()
        return tuple(AssetObservation(r[0],r[1],r[2],r[3],json.loads(r[4]),
                                      datetime.fromisoformat(r[5]),r[6],r[7]) for r in rows)

    def verify(self) -> bool:
        with self._lock:
            self._ensure_open()
            rows = self._db.execute("""SELECT observation_id,task_id,principal_id,target,
                result_json,observed_at,previous_digest,digest FROM asset_observations
                ORDER BY sequence""").fetchall()
        previous = ""
        try:
            for r in rows:
                if r[6] != previous:
                    return False
                if self._digest(r[0],r[1],r[2],r[3],r[4],r[5],r[6]) != r[7]:
                    return False
                if self._canonical(json.loads(r[4])) != r[4]:
                    return False
                previous = r[7]
            return True
        except (TypeError, ValueError, json.JSONDecodeError):
            return False

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._db.close()
                self._closed = True
