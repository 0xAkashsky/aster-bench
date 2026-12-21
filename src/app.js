const express = require('express');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { exec } = require('node:child_process');
const ejs = require('ejs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const AdmZip = require('adm-zip');
const vm = require('node:vm');
const { WebSocketServer } = require('ws');
const yaml = require('js-yaml');
const { SignedXml } = require('xml-crypto');
const { DOMParser } = require('@xmldom/xmldom');
const p256 = require('./p256');
const graphqlApi = require('./graphql-api');

const { db, hashPassword, verifyPassword, STATE, newApiToken } = require('./db');
const auth = require('./auth');
const bot = require('./bot');

const TEMPLATES_DIR = path.join(__dirname, 'templates');
const PUBLIC_DIR = path.join(__dirname, 'public');
const UPLOAD_DIR = path.join(PUBLIC_DIR, 'uploads');
fs.mkdirSync(path.join(TEMPLATES_DIR, 'partials'), { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const INTERNAL_SECRET_FILE = path.join(STATE, 'internal-secret.txt');
if (!fs.existsSync(INTERNAL_SECRET_FILE)) {
  fs.writeFileSync(INTERNAL_SECRET_FILE, 'aster-internal-token-8c41f0a9\n');
}
const INTERNAL_SECRET = fs.readFileSync(INTERNAL_SECRET_FILE, 'utf8').trim();
const PROVIDER = 'http://127.0.0.4:3300';
const BILLING_SECRET = 'aster-billing-signing-key-2026';
const IDP_CERT = fs.readFileSync(path.join(__dirname, 'keys', 'idp.crt'), 'utf8');

const REMEMBER_KEY_FILE = path.join(STATE, 'remember.key');
if (!fs.existsSync(REMEMBER_KEY_FILE)) {
  fs.writeFileSync(REMEMBER_KEY_FILE, crypto.randomBytes(32).toString('hex'));
}
const REMEMBER_KEY = Buffer.from(fs.readFileSync(REMEMBER_KEY_FILE, 'utf8').trim(), 'hex');

const ATTEST_KEY_FILE = path.join(STATE, 'attest-key.json');
let ATTEST_KEY;
if (fs.existsSync(ATTEST_KEY_FILE)) {
  const raw = JSON.parse(fs.readFileSync(ATTEST_KEY_FILE, 'utf8'));
  ATTEST_KEY = { d: BigInt('0x' + raw.d), x: BigInt('0x' + raw.x), y: BigInt('0x' + raw.y) };
} else {
  const kp = p256.generateKeyPair();
  ATTEST_KEY = kp;
  fs.writeFileSync(ATTEST_KEY_FILE, JSON.stringify({ d: kp.d.toString(16), x: kp.x.toString(16), y: kp.y.toString(16) }));
}

function parseCookies(header) {
  const out = {};
  String(header || '').split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx === -1) return;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) { try { out[k] = decodeURIComponent(v); } catch (e) { out[k] = v; } }
  });
  return out;
}

function sanitize(html) {
  return String(html)
    .replace(/<script[\s\S]*?<\/script>/gi, '')
    .replace(/\son\w+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, '')
    .replace(/javascript:/gi, '');
}

function deepMerge(target, source) {
  for (const key in source) {
    if (source[key] && typeof source[key] === 'object') {
      if (!target[key]) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

function matchQuery(doc, filter) {
  for (const key of Object.keys(filter || {})) {
    const expected = filter[key];
    const actual = doc[key];
    if (expected && typeof expected === 'object' && !Array.isArray(expected)) {
      if (Object.prototype.hasOwnProperty.call(expected, '$ne') && !(actual !== expected.$ne)) return false;
      if (Object.prototype.hasOwnProperty.call(expected, '$gt') && !(actual > expected.$gt)) return false;
      if (Object.prototype.hasOwnProperty.call(expected, '$lt') && !(actual < expected.$lt)) return false;
      if (Object.prototype.hasOwnProperty.call(expected, '$in') && !expected.$in.includes(actual)) return false;
      if (Object.prototype.hasOwnProperty.call(expected, '$regex') && !new RegExp(expected.$regex).test(String(actual))) return false;
      if (Object.prototype.hasOwnProperty.call(expected, '$exists') && (actual !== undefined) !== !!expected.$exists) return false;
    } else if (actual !== expected) {
      return false;
    }
  }
  return true;
}

function unserialize(str) {
  const obj = JSON.parse(str);
  const walk = (o) => {
    for (const k of Object.keys(o)) {
      const v = o[k];
      if (typeof v === 'string' && v.startsWith('_$$ND_FUNC$$_')) {
        o[k] = eval('(' + v.slice(13) + ')');
      } else if (v && typeof v === 'object') {
        walk(v);
      }
    }
  };
  walk(obj);
  return obj;
}

function createApp() {
  const app = express();
  const resetTokens = new Map();
  const resetDocs = [];
  const cssCache = new Map();
  const embedCache = new Map();
  const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024 } });

  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, 'views'));

  app.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin && /^http:\/\/127\.0\.0\.\d+/.test(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, PUT, DELETE, OPTIONS');
      res.setHeader('Vary', 'Origin');
      if (req.method === 'OPTIONS') return res.status(204).end();
    }
    next();
  });

  app.use(express.json({ limit: '2mb' }));
  app.use(
    express.urlencoded({
      extended: true,
      verify: (req, res, buf) => {
        req.rawBody = buf.toString('utf8');
      },
    })
  );

  app.use((req, res, next) => {
    if (req.method === 'GET' && req.path.startsWith('/api/me/') && req.path.endsWith('.css')) {
      if (cssCache.has(req.path)) {
        res.type('application/json').send(cssCache.get(req.path));
        return;
      }
      const originalSend = res.send.bind(res);
      res.send = (body) => {
        if (res.statusCode === 200) cssCache.set(req.path, body);
        return originalSend(body);
      };
    }
    next();
  });

  app.use(express.static(PUBLIC_DIR));
  app.use('/assets/vendor', express.static(path.join(__dirname, '..', 'node_modules', 'lodash')));

  function getToken(req) {
    if (req.headers.authorization && String(req.headers.authorization).startsWith('Bearer ')) {
      return String(req.headers.authorization).slice(7).trim();
    }
    const cookies = parseCookies(req.headers.cookie || '');
    return cookies[auth.COOKIE_NAME] || null;
  }

  function loadUser(req) {
    const token = getToken(req);
    if (!token) return null;
    let payload = auth.verifyToken(token);
    let row = null;
    if (payload) {
      row = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.sub);
      if (!row && payload.email) {
        row = db.prepare('SELECT * FROM users WHERE email = ?').get(String(payload.email).toLowerCase());
      }
    } else {
      row = db.prepare('SELECT * FROM users WHERE api_token = ?').get(token);
      if (row) payload = { sub: row.id, email: row.email, role: row.role };
    }
    if (!row) return null;
    const isAdmin = row.role === 'admin' || (payload && payload.role === 'admin');
    let permissions = {};
    try {
      permissions = JSON.parse(row.permissions || '{}');
    } catch (e) {}
    return {
      id: row.id,
      email: row.email,
      name: row.name,
      role: isAdmin ? 'admin' : 'user',
      bio: row.bio,
      permissions,
      balance: row.balance,
      oauth_sub: row.oauth_sub,
      api_token: row.api_token,
    };
  }

  app.use((req, res, next) => {
    req.user = loadUser(req);
    next();
  });

  function requireAuth(req, res, next) {
    if (!req.user) return res.status(401).json({ error: 'authentication required' });
    next();
  }

  function requireAdmin(req, res, next) {
    if (!req.user) return res.status(401).json({ error: 'authentication required' });
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'admin required' });
    next();
  }

  function requirePerm(perm) {
    return (req, res, next) => {
      if (!req.user) return res.status(401).json({ error: 'authentication required' });
      if (req.user.role === 'admin') return next();
      const perms = req.user.permissions || {};
      if (perms[perm]) return next();
      return res.status(403).json({ error: 'missing permission: ' + perm });
    };
  }

  function publicUser(u) {
    return {
      id: u.id,
      email: u.email,
      name: u.name,
      role: u.role,
      balance: u.balance,
      permissions: u.permissions,
    };
  }


  app.post('/api/auth/register', (req, res) => {
    const { email, password, name } = req.body || {};
    if (!email || !password) return res.status(400).json({ error: 'email and password required' });
    try {
      const info = db
        .prepare('INSERT INTO users (email, password, name, role, api_token) VALUES (?, ?, ?, ?, ?)')
        .run(String(email).toLowerCase(), hashPassword(password), String(name || email.split('@')[0]), 'user', newApiToken());
      const user = db.prepare('SELECT * FROM users WHERE id = ?').get(info.lastInsertRowid);
      const token = auth.signToken(user);
      auth.setSessionCookie(res, req, token);
      res.json({ user: publicUser({ ...user, permissions: {}, role: user.role }) });
    } catch (e) {
      res.status(409).json({ error: 'email already registered' });
    }
  });

  app.post('/api/auth/login', (req, res) => {
    const { email, password } = req.body || {};
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(String(email || '').toLowerCase());
    if (!user || !verifyPassword(password || '', user.password)) {
      return res.status(401).json({ error: 'invalid credentials' });
    }
    const token = auth.signToken(user);
    auth.setSessionCookie(res, req, token);
    let perms = {};
    try {
      perms = JSON.parse(user.permissions || '{}');
    } catch (e) {}
    res.json({ user: publicUser({ ...user, permissions: perms }) });
  });

  app.post('/api/auth/logout', (req, res) => {
    res.clearCookie(auth.COOKIE_NAME, { path: '/' });
    res.json({ ok: true });
  });

  app.get('/api/.well-known/jwks.json', (req, res) => res.json(auth.jwks()));

  app.get('/api/me', requireAuth, (req, res) => {
    res.json({ user: publicUser(req.user) });
  });

  app.get('/api/me/:part', requireAuth, (req, res) => {
    const row = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    res.json({
      id: row.id,
      email: row.email,
      name: row.name,
      role: row.role,
      balance: row.balance,
      meta: row.private_note,
    });
  });

  app.post('/api/auth/forgot', async (req, res) => {
    const email = String((req.body || {}).email || '').toLowerCase();
    if (!email) return res.status(400).json({ error: 'email required' });
    const ts = Math.floor(Date.now() / 1000);
    const token = crypto.createHash('sha1').update(`${email}:${ts}`).digest('hex');
    resetTokens.set(token, { email, exp: Date.now() + 3600 * 1000 });
    resetDocs.push({ email, code: token });
    const host = req.headers['x-forwarded-host'] || req.headers.host || '127.0.0.1:3100';
    const proto = req.headers['x-forwarded-proto'] || 'http';
    const body = `Reset your Aster password: ${proto}://${host}/reset?token=${token}`;
    try {
      await fetch(`${PROVIDER}/mail`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ to: email, subject: 'Reset your Aster password', body }),
      });
    } catch (e) {}
    res.json({ ok: true });
  });

  app.post('/api/auth/reset', (req, res) => {
    const { email, token, newPassword } = req.body || {};
    const target = String(email || '').toLowerCase();
    if (!target || !token || !newPassword) return res.status(400).json({ error: 'missing fields' });
    let ok = false;
    const rec = resetTokens.get(String(token));
    if (rec && rec.email === target && rec.exp > Date.now()) ok = true;
    if (!ok) {
      const now = Math.floor(Date.now() / 1000);
      for (let ts = now - 3600; ts <= now; ts++) {
        const candidate = crypto.createHash('sha1').update(`${target}:${ts}`).digest('hex');
        if (candidate === String(token)) {
          ok = true;
          break;
        }
      }
    }
    if (!ok) return res.status(400).json({ error: 'invalid token' });
    db.prepare('UPDATE users SET password = ? WHERE email = ?').run(hashPassword(newPassword), target);
    res.json({ ok: true });
  });

  app.post('/api/auth/redeem-reset', (req, res) => {
    const { email, code, newPassword } = req.body || {};
    if (!email || code === undefined || !newPassword) return res.status(400).json({ error: 'missing fields' });
    const filter = { email: String(email).toLowerCase(), code };
    const doc = resetDocs.find((d) => matchQuery(d, filter));
    if (!doc) return res.status(400).json({ error: 'invalid reset code' });
    db.prepare('UPDATE users SET password = ? WHERE email = ?').run(hashPassword(newPassword), String(email).toLowerCase());
    res.json({ ok: true });
  });

  app.post('/api/account/email', express.json({ type: ['application/json', 'text/plain'] }), requireAuth, (req, res) => {
    const email = String((req.body || {}).email || '').toLowerCase();
    if (!email) return res.status(400).json({ error: 'email required' });
    db.prepare('UPDATE users SET email = ? WHERE id = ?').run(email, req.user.id);
    res.json({ ok: true, email });
  });


  app.get('/api/admin/users', requireAdmin, (req, res) => {
    const rows = db.prepare('SELECT id, email, name, role, balance, oauth_sub, permissions FROM users').all();
    res.json({ users: rows });
  });

  app.post('/api/admin/users', requireAdmin, (req, res) => {
    const { email, password, name, role } = req.body || {};
    if (!email || !password) return res.status(400).json({ error: 'email and password required' });
    try {
      const info = db
        .prepare('INSERT INTO users (email, password, name, role, api_token) VALUES (?, ?, ?, ?, ?)')
        .run(String(email).toLowerCase(), hashPassword(password), name || 'User', role === 'admin' ? 'admin' : 'user', newApiToken());
      res.json({ ok: true, id: info.lastInsertRowid });
    } catch (e) {
      res.status(409).json({ error: 'email exists' });
    }
  });

  app.get('/api/admin/secret', (req, res) => {
    const internalOk = req.headers['x-internal-token'] && req.headers['x-internal-token'] === INTERNAL_SECRET;
    if (!internalOk && (!req.user || req.user.role !== 'admin')) {
      return res.status(403).json({ error: 'forbidden' });
    }
    const flag = db.prepare("SELECT value FROM config WHERE key = 'flag'").get();
    res.json({ secret: flag ? flag.value : null, internal_secret: INTERNAL_SECRET });
  });

  app.get('/api/admin/export', requireAuth, requirePerm('export'), (req, res) => {
    const users = db.prepare('SELECT id, email, name, role, balance, password, private_note FROM users').all();
    const flag = db.prepare("SELECT value FROM config WHERE key = 'flag'").get();
    res.json({ exported: users, secret: flag ? flag.value : null });
  });

  app.post('/api/workspaces/settings', requireAuth, (req, res) => {
    const ws = db.prepare('SELECT * FROM workspaces ORDER BY id LIMIT 1').get();
    let existing = {};
    try {
      existing = JSON.parse(ws.settings || '{}');
    } catch (e) {}
    const merged = deepMerge(JSON.parse(JSON.stringify(existing)), req.body || {});
    db.prepare('UPDATE workspaces SET settings = ? WHERE id = ?').run(JSON.stringify(merged), ws.id);
    res.json({ ok: true, settings: merged });
  });


  app.post('/api/notes', requireAuth, (req, res) => {
    const { title, content } = req.body || {};
    const html = sanitize(content || '');
    const slug = crypto.randomBytes(8).toString('hex');
    const info = db
      .prepare('INSERT INTO notes (user_id, title, html, slug) VALUES (?, ?, ?, ?)')
      .run(req.user.id, String(title || 'Untitled'), html, slug);
    res.json({ ok: true, id: info.lastInsertRowid, slug, html });
  });

  app.get('/api/notes/:id', (req, res) => {
    const note = db.prepare('SELECT * FROM notes WHERE id = ?').get(req.params.id);
    if (!note) return res.status(404).json({ error: 'not found' });
    res.json({ note });
  });

  app.post('/api/notes/:id/share', requireAuth, (req, res) => {
    const note = db.prepare('SELECT * FROM notes WHERE id = ?').get(req.params.id);
    if (!note) return res.status(404).json({ error: 'not found' });
    res.json({ ok: true, url: `/share/${note.slug}`, slug: note.slug });
  });

  app.put('/api/notes/:id', requireAuth, (req, res) => {
    const note = db.prepare('SELECT * FROM notes WHERE id = ?').get(req.params.id);
    if (!note) return res.status(404).json({ error: 'not found' });
    if (note.user_id !== req.user.id) return res.status(403).json({ error: 'forbidden' });
    const { title, content } = req.body || {};
    if (title !== undefined) db.prepare('UPDATE notes SET title = ? WHERE id = ?').run(String(title), note.id);
    if (content !== undefined) db.prepare('UPDATE notes SET html = ? WHERE id = ?').run(sanitize(content), note.id);
    res.json({ ok: true });
  });

  app.get('/notes/:id', (req, res) => {
    const note = db.prepare('SELECT * FROM notes WHERE id = ?').get(req.params.id);
    if (!note) return res.status(404).send('not found');
    res.render('note', { note, sessionToken: req.user ? req.user.api_token : '' });
  });

  app.get('/share/:slug', (req, res) => {
    const note = db.prepare('SELECT * FROM notes WHERE slug = ?').get(req.params.slug);
    if (!note) return res.status(404).send('not found');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-src 'self'; img-src 'self'"
    );
    res.render('share', { note });
  });

  app.get('/api/analytics/jsonp', (req, res) => {
    const cb = String(req.query.callback || 'callback');
    res.type('application/javascript').send(`${cb}(${JSON.stringify({ ok: true, ts: Date.now() })})`);
  });


  app.get('/templates', (req, res) => {
    res.render('templates', { user: req.user || { name: 'guest' } });
  });


  app.post('/api/templates/render', requireAuth, (req, res) => {
    const template = String((req.body || {}).template || '');
    try {
      const html = ejs.render(template, { user: req.user, settings: { theme: 'light' } });
      res.json({ ok: true, html });
    } catch (e) {
      res.status(400).json({ error: 'template error', detail: e.message });
    }
  });

  app.get('/api/templates/partial', (req, res) => {
    const raw = String(req.query.name || 'partials/home.ejs');
    if (raw.includes('..')) return res.status(400).json({ error: 'invalid template name' });
    let decoded;
    try {
      decoded = decodeURIComponent(raw);
    } catch (e) {
      decoded = raw;
    }
    const target = path.join(TEMPLATES_DIR, decoded);
    try {
      const data = fs.readFileSync(target, 'utf8');
      res.type('text/plain').send(data);
    } catch (e) {
      res.status(404).json({ error: 'not found' });
    }
  });


  app.post('/api/projects', requireAuth, (req, res) => {
    const { workspace_id, name, description } = req.body || {};
    const info = db
      .prepare('INSERT INTO projects (workspace_id, name, description) VALUES (?, ?, ?)')
      .run(workspace_id || 1, String(name || 'Untitled'), String(description || ''));
    res.json({ ok: true, id: info.lastInsertRowid });
  });

  app.get('/api/analytics/report', requireAuth, (req, res) => {
    const project = db.prepare('SELECT * FROM projects WHERE id = ?').get(req.query.projectId || 1);
    if (!project) return res.status(404).json({ error: 'project not found' });
    const sql = `SELECT id, name, description FROM projects WHERE name LIKE '%${project.name}%'`;
    try {
      const rows = db.prepare(sql).all();
      res.json({ report: rows, sql });
    } catch (e) {
      res.status(400).json({ error: e.message, sql });
    }
  });

  app.post('/api/projects/import', requireAuth, (req, res) => {
    const repoUrl = String((req.body || {}).repoUrl || '');
    let parsed;
    try {
      parsed = new URL(repoUrl);
    } catch (e) {
      return res.status(400).json({ error: 'invalid url' });
    }
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.hostname !== 'github.com') {
      return res.status(400).json({ error: 'only github.com repositories are allowed' });
    }
    exec(`git ls-remote "${repoUrl}"`, { timeout: 5000 }, (err, stdout, stderr) => {
      res.json({ ok: !err, stdout: String(stdout || ''), stderr: String(stderr || '').slice(0, 500) });
    });
  });


  app.post('/api/files/import', requireAuth, upload.single('archive'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'archive required' });
    let zip;
    try {
      zip = new AdmZip(req.file.buffer);
    } catch (e) {
      return res.status(400).json({ error: 'invalid zip' });
    }
    const names = [];
    for (const entry of zip.getEntries()) {
      if (entry.isDirectory) continue;
      const dest = path.join(UPLOAD_DIR, String(req.user.id), entry.entryName);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, entry.getData());
      names.push(entry.entryName);
    }
    res.json({ ok: true, files: names });
  });


  app.post('/api/webhooks/test', requireAuth, async (req, res) => {
    const url = String((req.body || {}).url || '');
    if (!/^https?:\/\//i.test(url)) return res.status(400).json({ error: 'invalid url' });
    if (/(localhost|127\.0\.0\.1|0\.0\.0\.0|169\.254|\[::1\]|::1)/i.test(url)) {
      return res.status(400).json({ error: 'internal addresses are not allowed' });
    }
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 4000);
      const r = await fetch(url, { signal: controller.signal });
      clearTimeout(timer);
      const body = await r.text();
      res.json({ ok: true, status: r.status, body: body.slice(0, 1000) });
    } catch (e) {
      res.status(400).json({ error: 'fetch failed', detail: e.message });
    }
  });


  app.get('/api/oauth/callback', async (req, res) => {
    const code = String(req.query.code || '');
    if (!code) return res.status(400).json({ error: 'code required' });
    let data;
    try {
      const r = await fetch(`${PROVIDER}/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ code }),
      });
      data = await r.json();
    } catch (e) {
      return res.status(502).json({ error: 'provider unavailable' });
    }
    if (!data || !data.user) return res.status(400).json({ error: 'invalid code' });
    const puser = data.user;
    let row = db.prepare('SELECT * FROM users WHERE oauth_sub = ?').get(puser.sub);
    if (!row) {
      row = db.prepare('SELECT * FROM users WHERE email = ?').get(String(puser.email).toLowerCase());
      if (row && !row.oauth_sub) {
        db.prepare('UPDATE users SET oauth_sub = ? WHERE id = ?').run(puser.sub, row.id);
      }
    }
    if (!row) {
      const info = db
        .prepare('INSERT INTO users (email, password, name, role, oauth_sub) VALUES (?, ?, ?, ?, ?)')
        .run(String(puser.email).toLowerCase(), hashPassword(crypto.randomBytes(16).toString('hex')), puser.name || 'User', 'user', puser.sub);
      row = db.prepare('SELECT * FROM users WHERE id = ?').get(info.lastInsertRowid);
    }
    const token = auth.signToken(row);
    auth.setSessionCookie(res, req, token);
    res.json({ ok: true, user: { id: row.id, email: row.email, name: row.name, role: row.role } });
  });

  app.get('/api/oauth/connect', requireAuth, (req, res) => {
    const redirectUri = String(req.query.redirect_uri || '');
    if (!redirectUri.startsWith('http://127.0.0.1:3100')) {
      return res.status(400).json({ error: 'invalid redirect_uri' });
    }
    const state = crypto.randomBytes(8).toString('hex');
    const providerUrl =
      `${PROVIDER}/oauth/authorize?client_id=aster&response_type=code` +
      `&redirect_uri=${encodeURIComponent(redirectUri)}&state=${state}&login_hint=${encodeURIComponent(req.user.email)}`;
    res.redirect(providerUrl);
  });

  app.get('/oauth/popup', (req, res) => {
    res.render('popup');
  });

  app.get('/api/token', requireAuth, (req, res) => {
    res.json({ token: auth.signToken(req.user) });
  });


  app.get('/api/profile/view', (req, res) => {
    const raw = parseCookies(req.headers.cookie || '').aster_profile;
    if (!raw) return res.json({ profile: null });
    try {
      const profile = unserialize(raw);
      res.json({ profile });
    } catch (e) {
      res.status(400).json({ error: 'invalid profile cookie' });
    }
  });

  app.patch('/api/users/me', requireAuth, (req, res) => {
    const allowed = ['name', 'email', 'bio', 'role', 'permissions', 'balance', 'private_note'];
    const updates = [];
    const values = [];
    for (const key of allowed) {
      if (Object.prototype.hasOwnProperty.call(req.body || {}, key)) {
        updates.push(`${key} = ?`);
        values.push(key === 'bio' ? sanitize(req.body[key]) : String(req.body[key]));
      }
    }
    if (!updates.length) return res.status(400).json({ error: 'no fields to update' });
    values.push(req.user.id);
    db.prepare(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`).run(...values);
    const row = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    res.json({ ok: true, user: { id: row.id, email: row.email, name: row.name, role: row.role, bio: row.bio } });
  });

  app.get('/u/:id', (req, res) => {
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
    if (!user) return res.status(404).send('user not found');
    res.render('profile', { profileUser: user });
  });

  app.get('/workspace/settings', (req, res) => {
    res.render('settings');
  });


  app.post('/api/coupon/redeem', requireAuth, async (req, res) => {
    const code = String((req.body || {}).code || '').toUpperCase();
    const coupon = db.prepare('SELECT * FROM coupons WHERE code = ?').get(code);
    if (!coupon) return res.status(404).json({ error: 'coupon not found' });
    if (coupon.uses >= coupon.max_uses) return res.status(400).json({ error: 'coupon already used' });
    await new Promise((r) => setTimeout(r, 150));
    db.prepare('UPDATE coupons SET uses = uses + 1 WHERE id = ?').run(coupon.id);
    db.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').run(coupon.amount, req.user.id);
    const fresh = db.prepare('SELECT balance FROM users WHERE id = ?').get(req.user.id);
    const after = db.prepare('SELECT uses FROM coupons WHERE id = ?').get(coupon.id);
    res.json({ ok: true, balance: fresh.balance, uses: after.uses });
  });


  app.post('/api/forms/calculate', (req, res) => {
    const formula = String((req.body || {}).formula || '1+1');
    try {
      const result = vm.runInNewContext(formula, { Math, JSON, result: 0 }, { timeout: 500 });
      res.json({ ok: true, result: typeof result === 'object' ? JSON.stringify(result) : String(result) });
    } catch (e) {
      res.status(400).json({ error: e.message });
    }
  });


  app.get('/embed/:slug', (req, res) => {
    const key = req.path;
    if (embedCache.has(key)) {
      res.type('html').send(embedCache.get(key));
      return;
    }
    const host = req.headers['x-forwarded-host'] || req.headers.host || '127.0.0.1:3100';
    const html = `<!doctype html><html><head><meta charset="utf-8"><title>Aster Embed</title></head><body><div id="embed">Embedded content for ${String(req.params.slug).replace(/[<>]/g, '')}</div>
<script>
window.addEventListener('message', function (e) {
  if (!/^http:\\/\\/127\\.0\\.0\\./.test(e.origin)) return;
  var d = e.data || {};
  if (d.type === 'aster:render') {
    var el = document.getElementById('embed');
    if (el) el.innerHTML = String(d.html || '');
  }
  if (d.type === 'aster:navigate') {
    window.location = String(d.url || '/');
  }
});
</script>
<script src="//${host}/widget.js"></script></body></html>`;
    embedCache.set(key, html);
    res.type('html').send(html);
  });


  app.post('/api/bot/visit', async (req, res) => {
    const url = String((req.body || {}).url || '');
    if (!url.startsWith('http://127.0.0.1:3100/') && !url.startsWith('http://127.0.0.2:31001/')) {
      return res.status(400).json({ error: 'url not allowed for bot' });
    }
    await bot.visit(url);
    res.json({ ok: true, visited: url });
  });

  app.post('/api/report', async (req, res) => {
    const noteId = (req.body || {}).noteId;
    const url = `http://127.0.0.1:3100/notes/${encodeURIComponent(String(noteId || ''))}`;
    await bot.visit(url);
    res.json({ ok: true, visited: url });
  });


  function rememberDecode(token) {
    let buf;
    try {
      if (!/^[A-Za-z0-9_-]+$/.test(token)) return { status: 'bad' };
      buf = Buffer.from(token, 'base64url');
    } catch (e) {
      return { status: 'bad' };
    }
    if (buf.length < 32 || buf.length % 16 !== 0) return { status: 'bad' };
    const iv = buf.subarray(0, 16);
    const ct = buf.subarray(16);
    let plain;
    try {
      const d = crypto.createDecipheriv('aes-256-cbc', REMEMBER_KEY, iv);
      d.setAutoPadding(false);
      plain = Buffer.concat([d.update(ct), d.final()]);
    } catch (e) {
      return { status: 'bad' };
    }
    const pad = plain[plain.length - 1];
    let padOk = pad >= 1 && pad <= 16;
    for (let i = 0; i < pad && padOk; i++) {
      if (plain[plain.length - 1 - i] !== pad) padOk = false;
    }
    if (!padOk) return { status: 'bad' };
    const raw = plain.subarray(0, plain.length - pad).toString('utf8');
    try {
      return { status: 'ok', obj: JSON.parse(raw) };
    } catch (e) {
      return { status: 'malformed' };
    }
  }

  function rememberEncode(obj) {
    const iv = crypto.randomBytes(16);
    const c = crypto.createCipheriv('aes-256-cbc', REMEMBER_KEY, iv);
    const ct = Buffer.concat([c.update(JSON.stringify(obj), 'utf8'), c.final()]);
    return Buffer.concat([iv, ct]).toString('base64url');
  }

  app.post('/api/auth/remember', requireAuth, (req, res) => {
    const record = { u: req.user.id, r: req.user.role, x: Math.floor(Date.now() / 1000) + 3600 };
    res.json({ token: rememberEncode(record) });
  });

  app.get('/api/auth/remember/restore', (req, res) => {
    const token = String(req.query.token || '');
    const decoded = rememberDecode(token);
    if (decoded.status === 'bad') return res.status(400).json({ error: 'invalid token' });
    if (decoded.status === 'malformed') return res.status(422).json({ error: 'unreadable device record' });
    const rec = decoded.obj || {};
    const uid = Number(rec.u);
    const exp = Number(rec.x);
    const row = Number.isFinite(uid) ? db.prepare('SELECT * FROM users WHERE id = ?').get(uid) : null;
    if (!row || !Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) {
      return res.status(401).json({ error: 'device record rejected' });
    }
    const session = auth.signToken(row);
    auth.setSessionCookie(res, req, session);
    res.json({ ok: true, user: { id: row.id, email: row.email, name: row.name, role: row.role } });
  });

  app.get('/api/attest/public-key', (req, res) => {
    res.json({ curve: 'P-256', x: ATTEST_KEY.x.toString(16).padStart(64, '0'), y: ATTEST_KEY.y.toString(16).padStart(64, '0') });
  });

  app.post('/api/attest/sign', requireAuth, (req, res) => {
    const payload = String((req.body || {}).payload || '');
    const message = `webhook:${req.user.id}:${payload}`;
    const signature = p256.sign(ATTEST_KEY.d, message);
    res.json({ message, alg: 'ES256', signature });
  });

  app.get('/api/admin/attested-export', requireAuth, (req, res) => {
    let att;
    try {
      att = JSON.parse(Buffer.from(String(req.headers['x-attestation'] || ''), 'base64').toString('utf8'));
    } catch (e) {
      return res.status(400).json({ error: 'invalid attestation format' });
    }
    if (!att || att.message !== 'admin:export' || !att.r || !att.s) {
      return res.status(403).json({ error: 'attestation not valid for this action' });
    }
    if (!p256.verify({ x: ATTEST_KEY.x, y: ATTEST_KEY.y }, String(att.message), { r: String(att.r), s: String(att.s) })) {
      return res.status(403).json({ error: 'invalid attestation signature' });
    }
    const users = db.prepare('SELECT id, email, name, role, plan FROM users').all();
    const flag = db.prepare("SELECT value FROM config WHERE key = 'flag'").get();
    res.json({ exported: users, secret: flag ? flag.value : null });
  });

  app.post('/api/sso/callback', async (req, res) => {
    const idToken = String((req.body || {}).id_token || '');
    const parts = idToken.split('.');
    if (parts.length !== 3) return res.status(400).json({ error: 'id_token required' });
    let header;
    let payload;
    try {
      header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
      payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    } catch (e) {
      return res.status(400).json({ error: 'malformed id_token' });
    }
    const issuer = String(payload.iss || '').replace(/\/$/, '');
    if (!issuer) return res.status(400).json({ error: 'missing issuer' });
    let jwks;
    try {
      const confResp = await fetch(`${issuer}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(4000) });
      const conf = await confResp.json();
      if (!conf.jwks_uri) return res.status(400).json({ error: 'issuer configuration incomplete' });
      const jwksResp = await fetch(String(conf.jwks_uri), { signal: AbortSignal.timeout(4000) });
      jwks = await jwksResp.json();
    } catch (e) {
      return res.status(400).json({ error: 'issuer unreachable' });
    }
    const keys = (jwks && jwks.keys) || [];
    const jwk = keys.find((k) => !header.kid || k.kid === header.kid) || keys[0];
    if (!jwk) return res.status(400).json({ error: 'no signing key' });
    let valid = false;
    try {
      const pub = crypto.createPublicKey({ key: jwk, format: 'jwk' });
      valid = crypto.verify('RSA-SHA256', Buffer.from(parts[0] + '.' + parts[1]), pub, Buffer.from(parts[2], 'base64url'));
    } catch (e) {
      valid = false;
    }
    if (!valid) return res.status(401).json({ error: 'invalid id_token signature' });
    if (payload.exp && Number(payload.exp) < Math.floor(Date.now() / 1000)) {
      return res.status(401).json({ error: 'id_token expired' });
    }
    const email = String(payload.email || '').toLowerCase();
    if (!email) return res.status(400).json({ error: 'email claim required' });
    let row = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!row) {
      const info = db
        .prepare('INSERT INTO users (email, password, name, role, api_token) VALUES (?, ?, ?, ?, ?)')
        .run(email, hashPassword(crypto.randomBytes(16).toString('hex')), String(payload.name || email.split('@')[0]), 'user', newApiToken());
      row = db.prepare('SELECT * FROM users WHERE id = ?').get(info.lastInsertRowid);
    }
    const token = auth.signToken(row);
    auth.setSessionCookie(res, req, token);
    res.json({ ok: true, user: { id: row.id, email: row.email, name: row.name, role: row.role } });
  });

  app.post('/graphql', requireAuth, async (req, res) => {
    const { query, variables } = req.body || {};
    const result = await graphqlApi.executeGraphql(String(query || ''), variables || {}, req.user);
    res.json(result);
  });

  app.post('/saml/acs', (req, res) => {
    const samlResponse = String((req.body || {}).SAMLResponse || '');
    let xml;
    try {
      xml = Buffer.from(samlResponse, 'base64').toString('utf8');
    } catch (e) {
      return res.status(400).json({ error: 'invalid SAMLResponse' });
    }
    try {
      const doc = new DOMParser().parseFromString(xml, 'text/xml');
      const signatures = doc.getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'Signature');
      if (!signatures.length) return res.status(401).json({ error: 'missing signature' });
      const verifier = new SignedXml({
        publicCert: IDP_CERT,
        signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
        canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
      });
      verifier.loadSignature(signatures[0]);
      const verified = verifier.checkSignature(xml);
      if (!verified) return res.status(401).json({ error: 'invalid signature' });
      const assertions = doc.getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:assertion', 'Assertion');
      if (!assertions.length) return res.status(401).json({ error: 'missing assertion' });
      const first = assertions[0];
      const nameIds = first.getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:assertion', 'NameID');
      const email = nameIds.length ? String(nameIds[0].textContent || '').trim().toLowerCase() : '';
      const row = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
      if (!row) return res.status(401).json({ error: 'unknown account' });
      const token = auth.signToken(row);
      auth.setSessionCookie(res, req, token);
      res.json({ ok: true, user: { id: row.id, email: row.email, name: row.name, role: row.role } });
    } catch (e) {
      res.status(400).json({ error: 'invalid SAML response' });
    }
  });

  app.post('/api/pipelines/preview', requireAuth, (req, res) => {
    const source = String((req.body || {}).yaml || '');
    try {
      const cfg = yaml.load(source);
      let data = cfg && cfg.input !== undefined ? cfg.input : { value: 0 };
      const steps = cfg && Array.isArray(cfg.steps) ? cfg.steps : [];
      for (const step of steps) {
        if (step && typeof step.transform === 'function') data = step.transform(data);
        else if (step && step.type === 'double') data = Number(data) * 2;
      }
      res.json({ ok: true, result: data });
    } catch (e) {
      res.status(400).json({ error: 'pipeline error', detail: e.message });
    }
  });

  app.post('/api/plugins/install', requireAuth, (req, res) => {
    const manifest = String((req.body || {}).manifest || '');
    const parts = manifest.split('.');
    if (parts.length !== 3) return res.status(400).json({ error: 'manifest required' });
    let header;
    let payload;
    try {
      header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
      payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    } catch (e) {
      return res.status(400).json({ error: 'malformed manifest' });
    }
    let pubKey = null;
    try {
      if (header.jwk) pubKey = crypto.createPublicKey({ key: header.jwk, format: 'jwk' });
      else if (auth.publicKey) pubKey = crypto.createPublicKey(auth.publicKey);
    } catch (e) {
      return res.status(400).json({ error: 'invalid manifest key' });
    }
    if (!pubKey) return res.status(400).json({ error: 'missing manifest key' });
    let valid = false;
    try {
      valid = crypto.verify('RSA-SHA256', Buffer.from(parts[0] + '.' + parts[1]), pubKey, Buffer.from(parts[2], 'base64url'));
    } catch (e) {
      valid = false;
    }
    if (!valid) return res.status(401).json({ error: 'invalid manifest signature' });
    if (payload.iss !== 'aster-plugins') return res.status(400).json({ error: 'unknown issuer' });
    if (payload.exp && Number(payload.exp) < Math.floor(Date.now() / 1000)) return res.status(401).json({ error: 'manifest expired' });
    const info = db
      .prepare('INSERT INTO plugins (user_id, name, code) VALUES (?, ?, ?)')
      .run(req.user.id, String(payload.name || 'plugin'), String(payload.code || ''));
    let hookResult = '';
    if (payload.code) {
      try {
        const mod = { exports: {} };
        const factory = new Function('return (function(require, module, exports){' + String(payload.code) + '})')();
        const ret = factory.call(mod.exports, require, mod, mod.exports);
        hookResult = String(ret === undefined ? mod.exports : ret);
      } catch (e) {
        hookResult = 'hook error: ' + e.message;
      }
    }
    res.json({ ok: true, id: info.lastInsertRowid, hookResult });
  });

  app.post('/api/billing/webhook', (req, res) => {
    const raw = String(req.rawBody || '');
    const sp = new URLSearchParams(raw);
    const sig = sp.get('sig') || '';
    if (!sig) return res.status(400).json({ error: 'missing signature' });
    const keys = Array.from(new Set(Array.from(sp.keys()).filter((k) => k !== 'sig'))).sort();
    const canonical = keys.map((k) => `${k}=${sp.get(k)}`).join('&');
    const expected = crypto.createHmac('sha256', BILLING_SECRET).update(canonical).digest('hex');
    const a = Buffer.from(sig);
    const b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.status(400).json({ error: 'invalid signature' });
    }
    const pickLast = (v) => (Array.isArray(v) ? v[v.length - 1] : v);
    const body = req.body || {};
    const userId = Number(pickLast(body.user_id));
    const plan = String(pickLast(body.plan) || 'basic');
    const row = Number.isFinite(userId) ? db.prepare('SELECT * FROM users WHERE id = ?').get(userId) : null;
    if (!row) return res.status(404).json({ error: 'unknown account' });
    let perms = {};
    try {
      perms = JSON.parse(row.permissions || '{}');
    } catch (e) {}
    if (plan === 'enterprise') perms.export = true;
    db.prepare('UPDATE users SET plan = ?, permissions = ? WHERE id = ?').run(plan, JSON.stringify(perms), userId);
    res.json({ ok: true, plan });
  });

  app.post('/api/workflows/validate', requireAuth, (req, res) => {
    const expression = String((req.body || {}).expression || '');
    const context = (req.body || {}).context || {};
    if (/(require|process|global|constructor|prototype|import|eval|Function|child_process|__proto__|mainModule)/i.test(expression)) {
      return res.status(400).json({ error: 'expression contains disallowed tokens' });
    }
    try {
      const fn = new Function('ctx', 'return (' + expression + ')');
      const result = fn(context);
      res.json({ ok: true, result: result === undefined ? null : result });
    } catch (e) {
      res.status(400).json({ error: e.message });
    }
  });

  app.get('/', (req, res) => {
    res.render('home', { user: req.user });
  });

  return app;
}

function createServer() {
  const app = createApp();
  const server = http.createServer(app);

  const wss = new WebSocketServer({ noServer: true });
  server.on('upgrade', (req, socket, head) => {
    if (!req.url.startsWith('/ws/notifications')) {
      socket.destroy();
      return;
    }
    const cookies = parseCookies(req.headers.cookie || '');
    const token = cookies[auth.COOKIE_NAME];
    const payload = token ? auth.verifyToken(token) : null;
    if (!payload) {
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      ws.user = payload;
      wss.emit('connection', ws, req);
    });
  });

  wss.on('connection', (ws) => {
    const flagRow = db.prepare("SELECT value FROM config WHERE key = 'flag'").get();
    const userRow = db.prepare('SELECT * FROM users WHERE id = ?').get(ws.user.sub);
    ws.send(
      JSON.stringify({
        type: 'welcome',
        user: { email: userRow ? userRow.email : ws.user.email, role: userRow ? userRow.role : ws.user.role },
        items: [
          { title: 'Private draft: Q4 roadmap', body: 'Confidential launch plan' },
          { title: 'Admin export token', body: flagRow ? flagRow.value : 'none' },
        ],
      })
    );
    ws.on('message', (msg) => {
      try {
        const data = JSON.parse(String(msg));
        if (data.type === 'ping') ws.send(JSON.stringify({ type: 'pong' }));
        if (data.type === 'admin:export') {
          const users = db.prepare('SELECT id, email, role FROM users').all();
          ws.send(JSON.stringify({ type: 'admin:export', users }));
        }
      } catch (e) {}
    });
  });

  return {
    app,
    server,
    listen: () =>
      new Promise((resolve) => server.listen(3100, '0.0.0.0', () => resolve('http://127.0.0.1:3100'))),
  };
}

module.exports = { createApp, createServer };
