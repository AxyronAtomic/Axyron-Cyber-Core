-- Artifact object payloads stored in SQLite for database-backed storage tests.
CREATE TABLE IF NOT EXISTS artifact_objects (
    storage_key TEXT PRIMARY KEY,
    tenant_digest TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    data BLOB NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_artifact_objects_tenant ON artifact_objects(tenant_digest);
