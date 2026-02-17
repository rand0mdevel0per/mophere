import { Hono } from 'hono';

type Bindings = {
  DB: D1Database;
  ADMIN_TOKEN: string;
};

const app = new Hono<{ Bindings: Bindings }>();

// ── Middleware: Admin auth ────────────────────────────────────────────

function requireAdmin(c: any, next: () => Promise<void>) {
  const auth = c.req.header('Authorization');
  if (!auth || auth !== `Bearer ${c.env.ADMIN_TOKEN}`) {
    return c.json({ error: 'unauthorized' }, 401);
  }
  return next();
}

// ── Public Endpoints ─────────────────────────────────────────────────

// Health check
app.get('/api/health', (c) => {
  return c.json({ status: 'ok', service: 'ghost-authority', version: '0.1.0' });
});

// List all revocations
app.get('/api/v1/revocations', async (c) => {
  const { results } = await c.env.DB.prepare(
    'SELECT pubkey_hex, reason, revoked_at, revoked_by, notes FROM revocations ORDER BY revoked_at DESC'
  ).all();
  return c.json(results);
});

// Check single key
app.get('/api/v1/revocations/:pubkey_hex', async (c) => {
  const pubkey = c.req.param('pubkey_hex');
  const row = await c.env.DB.prepare(
    'SELECT pubkey_hex, reason, revoked_at, revoked_by, notes FROM revocations WHERE pubkey_hex = ?'
  ).bind(pubkey).first();

  if (!row) {
    return c.json({ status: 'clean', pubkey_hex: pubkey }, 404);
  }
  return c.json(row);
});

// Delta sync — revocations since timestamp
app.get('/api/v1/revocations/since/:timestamp', async (c) => {
  const timestamp = c.req.param('timestamp');
  const { results } = await c.env.DB.prepare(
    'SELECT pubkey_hex, reason, revoked_at, revoked_by, notes FROM revocations WHERE revoked_at > ? ORDER BY revoked_at ASC'
  ).bind(timestamp).all();
  return c.json(results);
});

// ── Admin Endpoints ──────────────────────────────────────────────────

// Revoke a key
app.post('/api/admin/revoke', requireAdmin, async (c) => {
  const body = await c.req.json<{
    pubkey_hex: string;
    reason: string;
    notes?: string;
  }>();

  if (!body.pubkey_hex || !body.reason) {
    return c.json({ error: 'pubkey_hex and reason are required' }, 400);
  }

  const validReasons = ['key_compromise', 'superseded', 'cessation', 'privilege_withdrawn'];
  if (!validReasons.includes(body.reason)) {
    return c.json({ error: `invalid reason, must be one of: ${validReasons.join(', ')}` }, 400);
  }

  const now = new Date().toISOString();
  const admin = c.req.header('X-Admin-Id') || 'admin';

  // Insert revocation
  await c.env.DB.prepare(
    'INSERT OR REPLACE INTO revocations (pubkey_hex, reason, revoked_at, revoked_by, notes) VALUES (?, ?, ?, ?, ?)'
  ).bind(body.pubkey_hex, body.reason, now, admin, body.notes || '').run();

  // Audit log
  await c.env.DB.prepare(
    'INSERT INTO audit_log (action, pubkey_hex, performed_by, performed_at, details) VALUES (?, ?, ?, ?, ?)'
  ).bind('revoke', body.pubkey_hex, admin, now, `reason=${body.reason}`).run();

  return c.json({ status: 'revoked', pubkey_hex: body.pubkey_hex, revoked_at: now }, 201);
});

// Unrevoke a key
app.delete('/api/admin/revoke/:pubkey_hex', requireAdmin, async (c) => {
  const pubkey = c.req.param('pubkey_hex');
  const now = new Date().toISOString();
  const admin = c.req.header('X-Admin-Id') || 'admin';

  const existing = await c.env.DB.prepare(
    'SELECT pubkey_hex FROM revocations WHERE pubkey_hex = ?'
  ).bind(pubkey).first();

  if (!existing) {
    return c.json({ error: 'key not found in revocation list' }, 404);
  }

  await c.env.DB.prepare('DELETE FROM revocations WHERE pubkey_hex = ?').bind(pubkey).run();

  // Audit log
  await c.env.DB.prepare(
    'INSERT INTO audit_log (action, pubkey_hex, performed_by, performed_at, details) VALUES (?, ?, ?, ?, ?)'
  ).bind('unrevoke', pubkey, admin, now, '').run();

  return c.json({ status: 'unrevoked', pubkey_hex: pubkey });
});

// View audit log
app.get('/api/admin/audit', requireAdmin, async (c) => {
  const limit = parseInt(c.req.query('limit') || '100');
  const { results } = await c.env.DB.prepare(
    'SELECT id, action, pubkey_hex, performed_by, performed_at, details FROM audit_log ORDER BY id DESC LIMIT ?'
  ).bind(limit).all();
  return c.json(results);
});

// ── Package Repository (Public) ───────────────────────────────────────

// List all packages
app.get('/api/v1/packages', async (c) => {
  const { results } = await c.env.DB.prepare(
    'SELECT name, version, description, category, signature, dependencies, size_bytes, published_at FROM packages ORDER BY name ASC'
  ).all();
  return c.json(results);
});

// Search packages by keyword
app.get('/api/v1/packages/search/:keyword', async (c) => {
  const keyword = `%${c.req.param('keyword')}%`;
  const { results } = await c.env.DB.prepare(
    'SELECT name, version, description, category, signature, dependencies, size_bytes FROM packages WHERE name LIKE ? OR description LIKE ? ORDER BY name ASC'
  ).bind(keyword, keyword).all();
  return c.json(results);
});

// Get single package info
app.get('/api/v1/packages/:name', async (c) => {
  const name = c.req.param('name');
  const row = await c.env.DB.prepare(
    'SELECT name, version, description, category, signature, dependencies, files, size_bytes, published_at, publisher FROM packages WHERE name = ?'
  ).bind(name).first();

  if (!row) {
    return c.json({ error: 'package not found' }, 404);
  }
  return c.json(row);
});

// ── Package Repository (Admin) ────────────────────────────────────────

// Publish or update a package
app.post('/api/admin/packages', requireAdmin, async (c) => {
  const body = await c.req.json<{
    name: string;
    version: string;
    description: string;
    category?: string;
    signature?: string;
    dependencies?: string[];
    files?: string[];
    size_bytes?: number;
  }>();

  if (!body.name || !body.version || !body.description) {
    return c.json({ error: 'name, version, and description are required' }, 400);
  }

  const now = new Date().toISOString();
  const admin = c.req.header('X-Admin-Id') || 'mophere';

  await c.env.DB.prepare(
    'INSERT OR REPLACE INTO packages (name, version, description, category, signature, dependencies, files, size_bytes, published_at, publisher) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  ).bind(
    body.name,
    body.version,
    body.description,
    body.category || 'system',
    body.signature || 'S1',
    JSON.stringify(body.dependencies || []),
    JSON.stringify(body.files || []),
    body.size_bytes || 0,
    now,
    admin
  ).run();

  return c.json({ status: 'published', name: body.name, version: body.version }, 201);
});

// Remove a package
app.delete('/api/admin/packages/:name', requireAdmin, async (c) => {
  const name = c.req.param('name');
  const existing = await c.env.DB.prepare(
    'SELECT name FROM packages WHERE name = ?'
  ).bind(name).first();

  if (!existing) {
    return c.json({ error: 'package not found' }, 404);
  }

  await c.env.DB.prepare('DELETE FROM packages WHERE name = ?').bind(name).run();
  return c.json({ status: 'removed', name });
});

export default app;
