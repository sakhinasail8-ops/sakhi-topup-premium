'use strict';

const http = require('node:http');
const { DatabaseSync } = require('node:sqlite');
const { randomBytes, scrypt, createHash, timingSafeEqual } = require('node:crypto');
const { promisify } = require('node:util');
const path = require('node:path');

const scryptAsync = promisify(scrypt);
const MAX_BODY = 16 * 1024;
const SESSION_MS = 30 * 24 * 60 * 60 * 1000;
const usernamePattern = /^[a-zA-Z0-9_]{3,32}$/;
const tokenPattern = /^[a-f0-9]{64}$/;

function createApp(dbPath = path.join(__dirname, 'chat.sqlite')) {
  const db = new DatabaseSync(dbPath);
  db.exec(`PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT NOT NULL COLLATE NOCASE UNIQUE, salt BLOB NOT NULL, password_hash BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), expires_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
    CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY, sender_id INTEGER NOT NULL REFERENCES users(id), recipient_id INTEGER NOT NULL REFERENCES users(id), text TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS messages_pair ON messages(sender_id, recipient_id, id);`);
  const statements = {
    user: db.prepare('SELECT * FROM users WHERE username = ?'),
    addUser: db.prepare('INSERT INTO users (username, salt, password_hash) VALUES (?, ?, ?)'),
    addSession: db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)'),
    session: db.prepare('SELECT users.id, users.username FROM sessions JOIN users ON users.id = sessions.user_id WHERE sessions.token_hash = ? AND sessions.expires_at > ?'),
    search: db.prepare("SELECT username FROM users WHERE username LIKE ? ESCAPE '\\' AND id != ? ORDER BY username LIMIT 50"),
    addMessage: db.prepare('INSERT INTO messages (sender_id, recipient_id, text, created_at) VALUES (?, ?, ?, ?)'),
    messages: db.prepare('SELECT m.id, s.username AS sender, r.username AS recipient, m.text, m.created_at AS createdAt FROM messages m JOIN users s ON s.id = m.sender_id JOIN users r ON r.id = m.recipient_id WHERE (m.sender_id = ? AND m.recipient_id = ?) OR (m.sender_id = ? AND m.recipient_id = ?) ORDER BY m.id DESC LIMIT 200'),
    cleanup: db.prepare('DELETE FROM sessions WHERE expires_at <= ?')
  };
  const limits = new Map();
  const timer = setInterval(() => {
    const now = Date.now();
    for (const [key, value] of limits) if (value.reset <= now) limits.delete(key);
    try { statements.cleanup.run(now); } catch (err) { console.error('Session cleanup failed', err.message); }
  }, 60_000);
  timer.unref();

  function send(res, status, body, headers = {}) {
    if (res.destroyed || res.writableEnded) return;
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...headers });
    res.end(JSON.stringify(body));
  }
  function limit(key, max, windowMs) {
    const now = Date.now();
    let item = limits.get(key);
    if (!item || item.reset <= now) {
      if (limits.size >= 10000 && !limits.has(key)) return false;
      item = { count: 0, reset: now + windowMs };
      limits.set(key, item);
    }
    return ++item.count <= max;
  }
  function readBody(req) {
    return new Promise((resolve, reject) => {
      let size = 0; const chunks = []; let failed = false;
      req.on('data', chunk => {
        size += chunk.length;
        if (size > MAX_BODY) {
          if (!failed) { failed = true; reject(Object.assign(new Error('Request terlalu besar'), { status: 413 })); }
          chunks.length = 0;
        } else if (!failed) chunks.push(chunk);
      });
      req.on('end', () => {
        if (failed) return;
        try {
          const data = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error();
          resolve(data);
        } catch { reject(Object.assign(new Error('JSON tidak valid'), { status: 400 })); }
      });
      req.on('error', reject);
    });
  }
  function issueSession(user) {
    const token = randomBytes(32).toString('hex');
    statements.addSession.run(createHash('sha256').update(token).digest('hex'), user.id, Date.now() + SESSION_MS);
    return { token, username: user.username };
  }
  async function handle(req, res) {
    const url = new URL(req.url, 'http://localhost');
    const ip = req.socket.remoteAddress || 'unknown';
    if (!limit(`all:${ip}`, 300, 60_000)) return send(res, 429, { error: 'Terlalu banyak permintaan' }, { 'Retry-After': '60' });
    const isAuth = req.method === 'POST' && (url.pathname === '/api/register' || url.pathname === '/api/login');
    if (isAuth) {
      if (!limit(`auth:${ip}`, 10, 60_000)) return send(res, 429, { error: 'Terlalu banyak percobaan' }, { 'Retry-After': '60' });
      const body = await readBody(req);
      if (typeof body.username !== 'string' || !usernamePattern.test(body.username) || typeof body.password !== 'string' || Buffer.byteLength(body.password) < 8 || Buffer.byteLength(body.password) > 256) return send(res, 400, { error: 'Username atau password tidak valid' });
      if (url.pathname === '/api/register') {
        if (statements.user.get(body.username)) return send(res, 409, { error: 'Username tidak tersedia' });
        const salt = randomBytes(16);
        const hash = await scryptAsync(body.password, salt, 64);
        let result;
        try { result = statements.addUser.run(body.username, salt, hash); }
        catch (error) { if (error.code === 'ERR_SQLITE_ERROR' && /UNIQUE constraint failed/.test(error.message)) return send(res, 409, { error: 'Username tidak tersedia' }); throw error; }
        return send(res, 201, issueSession({ id: result.lastInsertRowid, username: body.username }));
      }
      const user = statements.user.get(body.username);
      const salt = user ? user.salt : Buffer.alloc(16);
      const expected = user ? Buffer.from(user.password_hash) : Buffer.alloc(64);
      const actual = await scryptAsync(body.password, salt, 64);
      if (!timingSafeEqual(actual, expected) || !user) return send(res, 401, { error: 'Username atau password salah' });
      return send(res, 200, issueSession(user));
    }
    const match = /^Bearer ([a-f0-9]{64})$/i.exec(req.headers.authorization || '');
    const token = match && match[1];
    const user = token && tokenPattern.test(token) && statements.session.get(createHash('sha256').update(token).digest('hex'), Date.now());
    if (!user) return send(res, 401, { error: 'Autentikasi diperlukan' });
    if (req.method === 'GET' && url.pathname === '/api/users') {
      const q = url.searchParams.get('q') ?? '';
      if (q.length > 32 || (q && !/^[a-zA-Z0-9_]+$/.test(q))) return send(res, 400, { error: 'Pencarian tidak valid' });
      const escaped = q.replace(/[\\%_]/g, '\\$&');
      return send(res, 200, { users: statements.search.all(`%${escaped}%`, user.id).map(row => row.username) });
    }
    if (url.pathname === '/api/messages' && (req.method === 'GET' || req.method === 'POST')) {
      const body = req.method === 'POST' ? await readBody(req) : null;
      const targetName = body ? body.user : url.searchParams.get('user');
      if (typeof targetName !== 'string' || !usernamePattern.test(targetName)) return send(res, 400, { error: 'User tidak valid' });
      if (body && (typeof body.text !== 'string' || !body.text.trim() || Buffer.byteLength(body.text) > 4096)) return send(res, 400, { error: 'Pesan tidak valid' });
      const target = statements.user.get(targetName);
      if (!target) return send(res, 404, { error: 'User tidak ditemukan' });
      if (body) {
        const createdAt = new Date().toISOString();
        const result = statements.addMessage.run(user.id, target.id, body.text, createdAt);
        return send(res, 201, { id: Number(result.lastInsertRowid), sender: user.username, recipient: target.username, text: body.text, createdAt });
      }
      return send(res, 200, { messages: statements.messages.all(user.id, target.id, target.id, user.id).reverse() });
    }
    return send(res, 404, { error: 'Endpoint tidak ditemukan' });
  }
  const server = http.createServer((req, res) => {
    handle(req, res).catch(error => {
      if (!error.status) console.error('Request failed:', error.message);
      send(res, error.status || 500, { error: error.status ? error.message : 'Terjadi kesalahan server' });
    });
  });
  server.requestTimeout = 30_000;
  server.headersTimeout = 15_000;
  server.on('close', () => { clearInterval(timer); db.close(); });
  return server;
}

if (require.main === module) {
  const port = process.env.PORT || 3000;
  createApp().listen(port, '0.0.0.0', () => console.log(`Server mendengarkan port ${port}`));
}
module.exports = { createApp };
