"""Database adapter and migration runner for the server control plane.

SQLite is supported for development and the test suite. Staging and
production require PostgreSQL (enforced by :mod:`core.server.config`). The
repository layer uses ``?`` placeholders; the adapter rewrites them for the
configured driver.
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence
from urllib.parse import unquote, urlsplit

from core.server.config import ServerConfigError

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


class DatabaseError(RuntimeError):
    """Safe database failure that does not leak SQL or credentials."""


def _sqlite_path(url: str) -> Path:
    # sqlite:////abs/path.db -> //abs/path.db -> /abs/path.db
    remainder = url[len("sqlite:"):]
    if remainder.startswith("////"):
        raw = remainder[3:]
    elif remainder.startswith("///"):
        raw = remainder[2:]
    elif remainder.startswith("//"):
        raw = remainder[2:]
    else:
        raw = remainder.lstrip("/")
    raw = unquote(raw)
    if not raw:
        raise ServerConfigError("SQLite database URL has no path")
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    return path


@dataclass(frozen=True, slots=True)
class _Config:
    dialect: str
    sqlite_path: Path | None
    postgres_dsn: str | None


class Database:
    def __init__(self, url: str, *, timeout_seconds: float = 30.0) -> None:
        if not isinstance(url, str) or not url.strip():
            raise ServerConfigError("database URL is required")
        scheme = url.split(":", 1)[0].lower()
        if scheme == "sqlite":
            path = _sqlite_path(url)
            path.parent.mkdir(parents=True, exist_ok=True)
            self._config = _Config("sqlite", path, None)
        elif scheme in {"postgresql", "postgres"}:
            self._config = _Config("postgresql", None, url)
        else:
            raise ServerConfigError("unsupported database scheme")
        self._timeout = float(timeout_seconds)

    @property
    def dialect(self) -> str:
        return self._config.dialect

    @property
    def sqlite_path(self) -> Path | None:
        return self._config.sqlite_path

    def _postgres_driver(self):
        try:
            import psycopg  # type: ignore
            return psycopg
        except ImportError:
            try:
                import psycopg2  # type: ignore
                return psycopg2
            except ImportError:
                raise DatabaseError(
                    "PostgreSQL selected but no driver is installed; install the "
                    "server extra (psycopg[binary])"
                ) from None

    def _connect(self):
        if self._config.dialect == "sqlite":
            connection = sqlite3.connect(
                self._config.sqlite_path,
                timeout=self._timeout,
                isolation_level=None,
                check_same_thread=False,
            )
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA busy_timeout=30000")
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=FULL")
            return connection
        driver = self._postgres_driver()
        if driver.__name__ == "psycopg2":
            connection = driver.connect(self._config.postgres_dsn, connect_timeout=int(self._timeout))
            connection.autocommit = False
            return connection
        connection = driver.connect(self._config.postgres_dsn, connect_timeout=int(self._timeout))
        return connection

    @staticmethod
    def _adapt(sql: str) -> str:
        # Repository SQL never embeds a literal '?' character. Rewriting here
        # keeps one statement vocabulary for both backends.
        return sql.replace("?", "%s")

    def _execute(self, cursor: Any, sql: str, params: Sequence[Any]) -> Any:
        statement = sql if self._config.dialect == "sqlite" else self._adapt(sql)
        cursor.execute(statement, tuple(params))
        return cursor

    @contextmanager
    def transaction(self, *, immediate: bool = False) -> Iterator["Transaction"]:
        connection = self._connect()
        try:
            cursor = connection.cursor()
            try:
                if self._config.dialect == "sqlite":
                    cursor.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
                elif immediate:
                    cursor.execute("BEGIN")
                yield Transaction(self, connection, cursor)
                connection.commit()
            except BaseException:
                try:
                    connection.rollback()
                except Exception:
                    pass
                raise
            finally:
                try:
                    cursor.close()
                except Exception:
                    pass
        finally:
            try:
                connection.close()
            except Exception:
                pass

    def query_all(self, sql: str, params: Sequence[Any] = ()) -> list[Mapping[str, Any]]:
        with self.transaction() as tx:
            return tx.query_all(sql, params)

    def query_one(self, sql: str, params: Sequence[Any] = ()) -> Mapping[str, Any] | None:
        with self.transaction() as tx:
            return tx.query_one(sql, params)

    def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        with self.transaction(immediate=True) as tx:
            return tx.execute(sql, params)

    # -- migrations -----------------------------------------------------
    def migrate(self) -> int:
        """Apply pending migrations in order and return the resulting version."""
        dialect_dir = "postgres" if self._config.dialect == "postgresql" else "sqlite"
        directory = MIGRATIONS_DIR / dialect_dir
        if not directory.is_dir():
            raise DatabaseError("database migrations directory is missing")
        files = sorted(directory.glob("*.sql"))
        if not files:
            raise DatabaseError("no database migrations found")
        applied = 0
        with self.transaction(immediate=True) as tx:
            tx.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)"
            )
            done = {
                row["version"]
                for row in tx.query_all("SELECT version FROM schema_migrations")
            }
            for path in files:
                version = path.stem
                if version in done:
                    continue
                for statement in _statements(path.read_text(encoding="utf-8")):
                    tx.execute(statement)
                tx.execute(
                    "INSERT INTO schema_migrations(version, applied_at) VALUES(?,?)",
                    (version, _now()),
                )
                applied += 1
        return applied

    def schema_version(self) -> str | None:
        row = self.query_one(
            "SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1"
        )
        return None if row is None else str(row["version"])


class Transaction:
    def __init__(self, database: Database, connection: Any, cursor: Any) -> None:
        self._database = database
        self._connection = connection
        self._cursor = cursor

    def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        cursor = self._database._execute(self._cursor, sql, params)
        return max(cursor.rowcount, 0)

    def query_all(self, sql: str, params: Sequence[Any] = ()) -> list[Mapping[str, Any]]:
        cursor = self._database._execute(self._cursor, sql, params)
        rows = cursor.fetchall()
        if self._database.dialect == "sqlite":
            return [dict(row) for row in rows]
        names = [item[0] for item in cursor.description or ()]
        return [dict(zip(names, row)) for row in rows]

    def query_one(self, sql: str, params: Sequence[Any] = ()) -> Mapping[str, Any] | None:
        rows = self.query_all(sql, params)
        return rows[0] if rows else None

    def insert_returning_id(self, sql: str, params: Sequence[Any] = ()) -> Any:
        cursor = self._database._execute(self._cursor, sql, params)
        if self._database.dialect == "sqlite":
            return cursor.lastrowid
        row = cursor.fetchone()
        return row[0] if row else None


def _statements(script: str) -> list[str]:
    statements: list[str] = []
    buffer: list[str] = []
    for line in script.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("--"):
            continue
        buffer.append(line)
        if stripped.endswith(";"):
            statement = "\n".join(buffer).strip().rstrip(";").strip()
            if statement:
                statements.append(statement)
            buffer = []
    if buffer:
        statement = "\n".join(buffer).strip().rstrip(";").strip()
        if statement:
            statements.append(statement)
    return statements


def _now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()
