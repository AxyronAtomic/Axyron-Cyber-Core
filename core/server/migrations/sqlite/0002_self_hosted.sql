-- Operator-managed subscriptions for explicit self-hosted deployments.
CREATE TABLE IF NOT EXISTS self_hosted_subscriptions (
    tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    account_id TEXT NOT NULL,
    plan_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active','suspended')),
    limits_json TEXT NOT NULL,
    agents_json TEXT NOT NULL,
    tool_access TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
