'use strict';
/**
 * PATHWAY backend, part 1: authentication.
 * Zero npm dependencies. Needs Node 22.13+ (uses the built-in SQLite).
 *
 *   POST  /api/auth/signup   { name, password, locality }
 *   POST  /api/auth/login    { name, password, locality? }
 *   POST  /api/auth/logout
 *   GET   /api/auth/me
 *   POST  /api/auth/reset    { name, recoveryCode, newPassword }
 *   PATCH /api/profile       { locality }
 *   POST  /api/account/delete { password }
 *   GET   /api/health
 */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

// ---------------------------------------------------------------- config
const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const TRUST_PROXY = process.env.TRUST_PROXY === '1'; // set to 1 behind Render/Railway/Nginx
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data', 'pathway.db');
const SESSION_MS = 30 * 24 * 60 * 60 * 1000;
const SESSION_COOKIE = 'pw_session';
const MIN_PASSWORD = 6;
const MAX_PASSWORD = 128;
const DEFAULT_LOCALITY = 'Kota, Rajasthan';

// Only these files are ever served. Add new pages here as the prototype grows.
const PUBLIC_FILES = {
  '/': 'index.html',
  '/index.html': 'index.html',
  '/auth-client.js': 'auth-client.js',
};
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8' };

// ---------------------------------------------------------------- database
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pathway_id TEXT NOT NULL UNIQUE,
    handle TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    name_key TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    recovery_hash TEXT NOT NULL,
    locality TEXT NOT NULL,
    visits INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    last_login_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
`);

const q = {
  userByKey: db.prepare('SELECT * FROM users WHERE name_key = ?'),
  handleExists: db.prepare('SELECT 1 AS x FROM users WHERE handle = ?'),
  pathwayIdExists: db.prepare('SELECT 1 AS x FROM users WHERE pathway_id = ?'),
  insertUser: db.prepare(
    `INSERT INTO users (pathway_id, handle, name, name_key, password_hash, recovery_hash,
                        locality, visits, created_at, last_login_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
  ),
  touchLogin: db.prepare(
    'UPDATE users SET visits = visits + 1, last_login_at = ?, locality = ? WHERE id = ?'
  ),
  setLocality: db.prepare('UPDATE users SET locality = ? WHERE id = ?'),
  setCredentials: db.prepare('UPDATE users SET password_hash = ?, recovery_hash = ? WHERE id = ?'),
  deleteUser: db.prepare('DELETE FROM users WHERE id = ?'),
  insertSession: db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)'),
  sessionUser: db.prepare(
    `SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > ?`
  ),
  deleteSession: db.prepare('DELETE FROM sessions WHERE token_hash = ?'),
  deleteUserSessions: db.prepare('DELETE FROM sessions WHERE user_id = ?'),
  purgeSessions: db.prepare('DELETE FROM sessions WHERE expires_at <= ?'),
};

// ---------------------------------------------------------------- crypto helpers
const SCRYPT = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const scrypt = (pw, salt, len, opts) =>
  new Promise((resolve, reject) =>
    crypto.scrypt(pw, salt, len, opts, (err, key) => (err ? reject(err) : resolve(key)))
  );
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(password, salt, 64, SCRYPT);
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString('base64')}$${key.toString('base64')}`;
}

async function verifyPassword(password, stored) {
  const [alg, N, r, p, saltB64, keyB64] = String(stored).split('$');
  if (alg !== 'scrypt') return false;
  const expected = Buffer.from(keyB64, 'base64');
  const key = await scrypt(password, Buffer.from(saltB64, 'base64'), expected.length, {
    N: Number(N), r: Number(r), p: Number(p), maxmem: SCRYPT.maxmem,
  });
  return crypto.timingSafeEqual(key, expected);
}

// 16 characters from a 32-letter alphabet = 80 bits, shown as XXXX-XXXX-XXXX-XXXX
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function makeRecoveryCode() {
  let s = '';
  for (const b of crypto.randomBytes(16)) s += RECOVERY_ALPHABET[b % 32];
  return s.match(/.{4}/g).join('-');
}
const normalizeRecovery = (c) => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');

// ---------------------------------------------------------------- errors, validation
function fail(status, code, message, field) {
  const err = new Error(message);
  Object.assign(err, { status, code, field, expose: true });
  return err;
}

function normalizeName(v) {
  return String(v ?? '').normalize('NFKC').trim().replace(/\s+/g, ' ');
}

function cleanName(v) {
  const n = normalizeName(v);
  if (n.length < 2 || n.length > 40 || !/^[\p{L}\p{M}\p{N} ._'-]+$/u.test(n)) {
    throw fail(400, 'INVALID_NAME',
      'Name must be 2 to 40 characters: letters, numbers, spaces or . _ - only.', 'name');
  }
  return n;
}

function cleanNewPassword(v, name) {
  const p = typeof v === 'string' ? v : '';
  if (p.length < MIN_PASSWORD) {
    throw fail(400, 'INVALID_PASSWORD', `Password must be at least ${MIN_PASSWORD} characters.`, 'password');
  }
  if (p.length > MAX_PASSWORD) {
    throw fail(400, 'INVALID_PASSWORD', `Password must be at most ${MAX_PASSWORD} characters.`, 'password');
  }
  if (name && p.toLowerCase() === name.toLowerCase()) {
    throw fail(400, 'WEAK_PASSWORD', 'Password can’t be the same as your name.', 'password');
  }
  return p;
}

function cleanLocality(v) {
  const s = String(v ?? '').replace(/[\u0000-\u001f\u007f]/g, '').trim().replace(/\s+/g, ' ');
  if (!s) return DEFAULT_LOCALITY;
  if (s.length > 80) {
    throw fail(400, 'INVALID_LOCALITY', 'City / locality is too long (80 characters max).', 'locality');
  }
  return s;
}

// ---------------------------------------------------------------- rate limiting (in memory)
const buckets = new Map();
function limit(key, max, windowMs) {
  const now = Date.now();
  let b = buckets.get(key);
  if (!b || b.reset <= now) {
    b = { count: 0, reset: now + windowMs };
    buckets.set(key, b);
  }
  b.count += 1;
  if (b.count > max) {
    const retry = Math.ceil((b.reset - now) / 1000);
    const err = fail(429, 'RATE_LIMITED',
      `Too many attempts. Please wait ${Math.ceil(retry / 60)} minute(s) and try again.`);
    err.retryAfter = retry;
    throw err;
  }
}

setInterval(() => {
  const now = Date.now();
  for (const [k, b] of buckets) if (b.reset <= now) buckets.delete(k);
  q.purgeSessions.run(now);
}, 10 * 60 * 1000).unref();

// ---------------------------------------------------------------- http helpers
function clientIp(req) {
  if (TRUST_PROXY) {
    const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (xff) return xff;
  }
  return req.socket.remoteAddress || 'unknown';
}

function securityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
      "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
  );
  if (IS_PROD) res.setHeader('Strict-Transport-Security', 'max-age=15552000; includeSubDomains');
}

function sendJson(res, status, body, extraHeaders) {
  const data = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(data),
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(data);
}

function sendError(res, err) {
  const headers = err.retryAfter ? { 'Retry-After': String(err.retryAfter) } : undefined;
  sendJson(res, err.status, { error: { code: err.code, message: err.message, field: err.field } }, headers);
}

function readJson(req, limitBytes = 16 * 1024) {
  return new Promise((resolve, reject) => {
    const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (type !== 'application/json') return reject(fail(415, 'UNSUPPORTED', 'Send JSON.'));
    const chunks = [];
    let size = 0;
    let tooBig = false;
    req.on('data', (c) => {
      size += c.length;
      if (size > limitBytes) tooBig = true;
      else chunks.push(c);
    });
    req.on('error', reject);
    req.on('end', () => {
      if (tooBig) return reject(fail(413, 'TOO_LARGE', 'Request too large.'));
      try {
        const v = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        if (v === null || typeof v !== 'object' || Array.isArray(v)) throw new Error('shape');
        resolve(v);
      } catch {
        reject(fail(400, 'BAD_JSON', 'Invalid request.'));
      }
    });
  });
}

// Blocks cross-site requests from other websites (CSRF). Same-origin and curl pass.
function checkOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return;
  let host;
  try { host = new URL(origin).host; } catch { throw fail(403, 'BAD_ORIGIN', 'Request blocked.'); }
  const expected = (TRUST_PROXY && req.headers['x-forwarded-host']) || req.headers.host;
  if (host !== expected) throw fail(403, 'BAD_ORIGIN', 'Request blocked.');
}

// ---------------------------------------------------------------- sessions
function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i < 1) continue;
    try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); } catch { /* ignore */ }
  }
  return out;
}

function cookieHeader(value, maxAgeSec) {
  return `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}${IS_PROD ? '; Secure' : ''}`;
}

function startSession(userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  q.insertSession.run(sha256(token), userId, Date.now() + SESSION_MS);
  return cookieHeader(token, Math.floor(SESSION_MS / 1000));
}

function currentSession(req) {
  const token = parseCookies(req.headers.cookie)[SESSION_COOKIE];
  if (!token) return null;
  const tokenHash = sha256(token);
  const user = q.sessionUser.get(tokenHash, Date.now());
  return user ? { user, tokenHash } : null;
}

function requireSession(req) {
  const s = currentSession(req);
  if (!s) throw fail(401, 'UNAUTHENTICATED', 'Please log in.');
  return s;
}

const publicUser = (u) => ({
  id: u.pathway_id,
  handle: u.handle,
  name: u.name,
  locality: u.locality,
  visits: u.visits,
  createdAt: u.created_at,
});

// ---------------------------------------------------------------- account helpers
const slug = (name) =>
  name.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 20) || 'member';

function uniqueHandle(name) {
  for (let i = 0; i < 50; i++) {
    const h = `@${slug(name)}_${crypto.randomInt(100, 1000)}`;
    if (!q.handleExists.get(h)) return h;
  }
  return `@member_${crypto.randomBytes(4).toString('hex')}`;
}

function uniquePathwayId() {
  for (let i = 0; i < 50; i++) {
    const id = `PW-${crypto.randomInt(10000, 100000)}`;
    if (!q.pathwayIdExists.get(id)) return id;
  }
  return `PW-${crypto.randomBytes(5).toString('hex').toUpperCase()}`;
}

function clearCookieHeader() {
  return cookieHeader('', 0);
}

// ---------------------------------------------------------------- API routes
async function handleApi(req, res, pathname) {
  const method = req.method;
  if (method !== 'GET' && method !== 'HEAD') checkOrigin(req);
  const ip = clientIp(req);

  if (method === 'GET' && pathname === '/api/health') {
    return sendJson(res, 200, { ok: true });
  }

  if (method === 'GET' && pathname === '/api/auth/me') {
    const s = currentSession(req);
    if (!s) throw fail(401, 'UNAUTHENTICATED', 'Not logged in.');
    return sendJson(res, 200, { user: publicUser(s.user) });
  }

  if (method === 'POST' && pathname === '/api/auth/signup') {
    limit(`signup:${ip}`, 10, 60 * 60 * 1000);
    const body = await readJson(req);
    const name = cleanName(body.name);
    const password = cleanNewPassword(body.password, name);
    const locality = cleanLocality(body.locality);
    const key = name.toLowerCase();
    if (q.userByKey.get(key)) {
      throw fail(409, 'NAME_TAKEN', 'That name is already taken. Try adding your surname or a number.', 'name');
    }
    const passwordHash = await hashPassword(password);
    const recoveryCode = makeRecoveryCode();
    const recoveryHash = sha256(normalizeRecovery(recoveryCode));
    const now = Date.now();

    let userId = null;
    for (let attempt = 0; attempt < 3 && userId === null; attempt++) {
      try {
        const r = q.insertUser.run(uniquePathwayId(), uniqueHandle(name), name, key,
          passwordHash, recoveryHash, locality, now, now);
        userId = Number(r.lastInsertRowid);
      } catch (e) {
        if (/users\.name_key/.test(String(e.message))) {
          throw fail(409, 'NAME_TAKEN', 'That name is already taken. Try adding your surname or a number.', 'name');
        }
        if (!/UNIQUE/.test(String(e.message))) throw e; // handle / id clash: retry
      }
    }
    if (userId === null) throw fail(500, 'SERVER_ERROR', 'Could not create the account. Please try again.');

    const cookie = startSession(userId);
    const user = q.sessionUser.get(sha256(parseCookies(cookie)[SESSION_COOKIE]), now);
    return sendJson(res, 201, { user: publicUser(user), recoveryCode }, { 'Set-Cookie': cookie });
  }

  if (method === 'POST' && pathname === '/api/auth/login') {
    limit(`login-ip:${ip}`, 60, 15 * 60 * 1000);
    const body = await readJson(req);
    const name = normalizeName(body.name);
    const password = typeof body.password === 'string' ? body.password : '';
    if (!name || !password || name.length > 80 || password.length > MAX_PASSWORD) {
      throw fail(400, 'INVALID', 'Enter your name and password.');
    }
    const key = name.toLowerCase();
    const bucketKey = `login:${ip}:${key}`;
    limit(bucketKey, 10, 15 * 60 * 1000);

    const user = q.userByKey.get(key);
    if (!user) throw fail(404, 'NO_ACCOUNT', 'No account with that name yet.');
    if (!(await verifyPassword(password, user.password_hash))) {
      throw fail(401, 'BAD_CREDENTIALS', 'Wrong password. Try again, or use “Forgot login or password?”.', 'password');
    }
    buckets.delete(bucketKey);

    const locality = body.locality === undefined ? user.locality : cleanLocality(body.locality);
    q.touchLogin.run(Date.now(), locality, user.id);
    const cookie = startSession(user.id);
    return sendJson(res, 200,
      { user: publicUser({ ...user, locality, visits: user.visits + 1 }) },
      { 'Set-Cookie': cookie });
  }

  if (method === 'POST' && pathname === '/api/auth/logout') {
    const s = currentSession(req);
    if (s) q.deleteSession.run(s.tokenHash);
    return sendJson(res, 200, { ok: true }, { 'Set-Cookie': clearCookieHeader() });
  }

  if (method === 'POST' && pathname === '/api/auth/reset') {
    limit(`reset-ip:${ip}`, 20, 60 * 60 * 1000);
    const body = await readJson(req);
    const name = normalizeName(body.name);
    const key = name.toLowerCase();
    limit(`reset:${ip}:${key}`, 5, 60 * 60 * 1000);
    const newPassword = cleanNewPassword(body.newPassword, name);

    const user = q.userByKey.get(key);
    const givenHash = sha256(normalizeRecovery(body.recoveryCode));
    if (!user || !safeEqual(givenHash, user.recovery_hash)) {
      throw fail(401, 'BAD_RECOVERY', 'Name or recovery code is incorrect.', 'recoveryCode');
    }

    // The old recovery code is single-use: issue a fresh one and sign out every old session.
    const passwordHash = await hashPassword(newPassword);
    const recoveryCode = makeRecoveryCode();
    q.setCredentials.run(passwordHash, sha256(normalizeRecovery(recoveryCode)), user.id);
    q.deleteUserSessions.run(user.id);
    const cookie = startSession(user.id);
    return sendJson(res, 200, { user: publicUser(user), recoveryCode }, { 'Set-Cookie': cookie });
  }

  if (method === 'PATCH' && pathname === '/api/profile') {
    const { user } = requireSession(req);
    const body = await readJson(req);
    const locality = cleanLocality(body.locality);
    q.setLocality.run(locality, user.id);
    return sendJson(res, 200, { user: publicUser({ ...user, locality }) });
  }

  if (method === 'POST' && pathname === '/api/account/delete') {
    const { user } = requireSession(req);
    limit(`delete:${user.id}`, 5, 15 * 60 * 1000);
    const body = await readJson(req);
    const password = typeof body.password === 'string' ? body.password : '';
    if (!password || !(await verifyPassword(password, user.password_hash))) {
      throw fail(401, 'BAD_CREDENTIALS', 'Wrong password.', 'password');
    }
    q.deleteUser.run(user.id); // sessions are removed by ON DELETE CASCADE
    return sendJson(res, 200, { ok: true }, { 'Set-Cookie': clearCookieHeader() });
  }

  throw fail(404, 'NOT_FOUND', 'Not found.');
}

// ---------------------------------------------------------------- static files
function serveStatic(req, res, pathname) {
  if (pathname === '/favicon.ico') { res.writeHead(204); return res.end(); }
  const file = PUBLIC_FILES[pathname];
  if (!file || (req.method !== 'GET' && req.method !== 'HEAD')) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('Not found');
  }
  fs.readFile(path.join(__dirname, file), (err, buf) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end(`${file} was not found next to server.js`);
    }
    res.writeHead(200, {
      'Content-Type': MIME[path.extname(file)] || 'application/octet-stream',
      'Cache-Control': 'no-cache',
    });
    res.end(req.method === 'HEAD' ? undefined : buf);
  });
}

// ---------------------------------------------------------------- server
const server = http.createServer(async (req, res) => {
  try {
    securityHeaders(res);
    const pathname = new URL(req.url, 'http://localhost').pathname;
    if (pathname.startsWith('/api/')) return await handleApi(req, res, pathname);
    return serveStatic(req, res, pathname);
  } catch (err) {
    if (err && err.expose) return sendError(res, err);
    console.error(err);
    if (!res.headersSent) {
      sendError(res, fail(500, 'SERVER_ERROR', 'Something went wrong. Please try again.'));
    }
  }
});

server.listen(PORT, () => console.log(`PATHWAY running on http://localhost:${PORT}`));

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => server.close(() => { db.close(); process.exit(0); }));
}