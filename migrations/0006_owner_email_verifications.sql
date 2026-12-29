CREATE TABLE IF NOT EXISTS owner_email_verifications (
 id TEXT PRIMARY KEY,
 owner_id TEXT NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
 target_email TEXT NOT NULL COLLATE NOCASE,
 code_hash TEXT NOT NULL,
 expires_at TEXT NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_owner_email_verifications_expiry ON owner_email_verifications(expires_at);
