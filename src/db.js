const { DatabaseSync } = require('node:sqlite');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const STATE = path.join(__dirname, '..', 'state');
fs.mkdirSync(STATE, { recursive: true });

const db = new DatabaseSync(path.join(STATE, 'aster.db'));
db.exec('PRAGMA journal_mode = WAL');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  name TEXT DEFAULT 'User',
  role TEXT DEFAULT 'user',
  bio TEXT DEFAULT '',
  permissions TEXT DEFAULT '{}',
  balance INTEGER DEFAULT 0,
  oauth_sub TEXT,
  private_note TEXT DEFAULT '',
  api_token TEXT,
  plan TEXT DEFAULT 'free'
);
CREATE TABLE IF NOT EXISTS workspaces (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  owner_id INTEGER NOT NULL,
  settings TEXT DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS projects (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  workspace_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  description TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  title TEXT DEFAULT '',
  html TEXT DEFAULT '',
  slug TEXT UNIQUE
);
CREATE TABLE IF NOT EXISTS coupons (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT UNIQUE NOT NULL,
  amount INTEGER NOT NULL,
  max_uses INTEGER NOT NULL DEFAULT 1,
  uses INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS documents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  workspace_id INTEGER NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS plugins (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  code TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS config (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
`);

function migrate() {
  const cols = db.prepare('PRAGMA table_info(users)').all().map((c) => c.name);
  if (!cols.includes('api_token')) db.exec('ALTER TABLE users ADD COLUMN api_token TEXT');
  if (!cols.includes('plan')) db.exec("ALTER TABLE users ADD COLUMN plan TEXT DEFAULT 'free'");
}
migrate();

function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const h = crypto.scryptSync(String(pw), salt, 32).toString('hex');
  return `${salt}:${h}`;
}

function verifyPassword(pw, stored) {
  const [salt, h] = String(stored).split(':');
  if (!salt || !h) return false;
  const calc = crypto.scryptSync(String(pw), salt, 32).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(calc), Buffer.from(h));
}

function newApiToken() {
  return crypto.randomBytes(4).toString('hex');
}

function seed() {
  const count = db.prepare('SELECT COUNT(*) AS c FROM users').get().c;
  if (count > 0) return;
  const ins = db.prepare('INSERT INTO users (email, password, name, role, bio, permissions, balance, private_note, api_token, plan) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
  ins.run('admin@aster.local', hashPassword('Admin#12345'), 'Ada Admin', 'admin', 'Platform administrator.', '{"export":true,"manage":true}', 0, 'admin-profile-note-001', newApiToken(), 'enterprise');
  ins.run('victim@aster.local', hashPassword('Victim#12345'), 'Vera Victim', 'user', 'Product designer at Acme Labs.', '{}', 500, 'victim-profile-note-9f2', newApiToken(), 'free');
  db.prepare('INSERT INTO workspaces (name, owner_id, settings) VALUES (?, ?, ?)').run('Acme Labs', 1, '{"theme":"light"}');
  db.prepare('INSERT INTO projects (workspace_id, name, description) VALUES (?, ?, ?)').run(1, 'Website', 'Marketing site');
  db.prepare('INSERT INTO coupons (code, amount, max_uses, uses) VALUES (?, ?, ?, ?)').run('WELCOME10', 250, 1, 0);
  db.prepare('INSERT INTO notes (user_id, title, html, slug) VALUES (?, ?, ?, ?)').run(1, 'Welcome', '<p>Welcome to Aster notes.</p>', 'welcome');
  db.prepare('INSERT INTO documents (workspace_id, title, body) VALUES (?, ?, ?)').run(1, 'Acme Q4 Roadmap', 'Public roadmap content.');
  db.prepare('INSERT INTO documents (workspace_id, title, body) VALUES (?, ?, ?)').run(1, 'Admin export token', 'FLAG{aster_production_admin_export}');
  db.prepare('INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)').run('flag', 'FLAG{aster_production_admin_export}');
}

seed();

module.exports = { db, hashPassword, verifyPassword, STATE, newApiToken };
