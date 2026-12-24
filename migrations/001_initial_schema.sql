-- KlarPay Shield Production Schema (PostgreSQL 16 / Supabase + SQLite WAL)
-- Supports Shopify Jan 1, 2027 Expiring Offline Access Tokens, OAuth CSRF state, encrypted credentials, and audit logs.

CREATE TABLE IF NOT EXISTS merchants (
    id TEXT PRIMARY KEY,
    shop_domain TEXT NOT NULL UNIQUE,
    shopify_access_token_enc TEXT NOT NULL,
    shopify_refresh_token_enc TEXT NOT NULL DEFAULT '',
    shopify_token_expires_at TEXT NOT NULL DEFAULT '',
    klarna_api_mode TEXT NOT NULL DEFAULT 'v4',
    klarna_partner_account_id TEXT,
    klarna_credentials_enc TEXT,
    klarna_webhook_secret_enc TEXT,
    paypal_client_id TEXT,
    paypal_secret_enc TEXT,
    paypal_webhook_id TEXT,
    billing_tier TEXT NOT NULL DEFAULT 'growth_149',
    monthly_case_quota INTEGER NOT NULL DEFAULT 60,
    cases_used_this_cycle INTEGER NOT NULL DEFAULT 0,
    auto_accept_loss_minor INTEGER NOT NULL DEFAULT 2500,
    auto_submit_enabled INTEGER NOT NULL DEFAULT 1,
    installed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS oauth_states (
    state_nonce TEXT PRIMARY KEY,
    shop_domain TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS disputes (
    id TEXT PRIMARY KEY,
    merchant_id TEXT NOT NULL REFERENCES merchants(id),
    provider TEXT NOT NULL CHECK (provider IN ('KLARNA', 'PAYPAL')),
    external_dispute_id TEXT NOT NULL,
    capture_or_txn_id TEXT NOT NULL,
    shopify_order_id TEXT,
    shopify_order_name TEXT,
    framework TEXT NOT NULL DEFAULT 'FRAMEWORK_2026',
    reason_code TEXT NOT NULL,
    state TEXT NOT NULL,
    amount_minor INTEGER NOT NULL,
    currency TEXT NOT NULL,
    deadline_at TEXT NOT NULL,
    triage_decision TEXT,
    attachment_id TEXT,
    pdf_sha256 TEXT,
    pdf_bytes INTEGER,
    rebuttal_source TEXT,
    rebuttal_text TEXT,
    submitted_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(provider, external_dispute_id)
);

CREATE TABLE IF NOT EXISTS webhook_events (
    idempotency_key TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    processed_status TEXT NOT NULL,
    received_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dispute_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_disputes_merchant_state ON disputes(merchant_id, state);
CREATE INDEX IF NOT EXISTS idx_disputes_deadline ON disputes(deadline_at);
