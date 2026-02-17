-- Ghost Authority: Certificate Revocation Database
-- Cloudflare D1 (SQLite) schema

CREATE TABLE IF NOT EXISTS revocations (
    pubkey_hex TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    revoked_at TEXT NOT NULL,
    revoked_by TEXT NOT NULL,
    notes TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL,
    pubkey_hex TEXT NOT NULL,
    performed_by TEXT NOT NULL,
    performed_at TEXT NOT NULL,
    details TEXT DEFAULT ''
);
