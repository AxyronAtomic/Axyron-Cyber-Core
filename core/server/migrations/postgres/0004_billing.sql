-- Self-service subscription checkout state and webhook idempotency.
CREATE TABLE IF NOT EXISTS billing_subscriptions (
    tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    customer_id TEXT,
    subscription_id TEXT UNIQUE,
    price_id TEXT,
    plan_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending','active','past_due','canceled','expired')),
    current_period_end TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_billing_subscriptions_external
    ON billing_subscriptions(provider, subscription_id);

CREATE TABLE IF NOT EXISTS billing_events (
    id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    tenant_id TEXT,
    processed_at TEXT NOT NULL
);
