-- Ghost Authority: Certificate Revocation + Package Repository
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

-- Package repository
CREATE TABLE IF NOT EXISTS packages (
    name TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    description TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'system',
    signature TEXT NOT NULL DEFAULT 'S1',
    dependencies TEXT DEFAULT '[]',
    files TEXT DEFAULT '[]',
    size_bytes INTEGER DEFAULT 0,
    published_at TEXT NOT NULL,
    publisher TEXT NOT NULL DEFAULT 'mophere'
);
