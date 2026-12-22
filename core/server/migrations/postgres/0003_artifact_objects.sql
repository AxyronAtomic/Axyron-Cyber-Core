-- Artifact object payloads stored in PostgreSQL for deployments without a persistent disk.
CREATE TABLE IF NOT EXISTS artifact_objects (
    storage_key TEXT PRIMARY KEY,
    tenant_digest TEXT NOT NULL,
    size_bytes BIGINT NOT NULL,
    sha256 TEXT NOT NULL,
    data BYTEA NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_artifact_objects_tenant ON artifact_objects(tenant_digest);
