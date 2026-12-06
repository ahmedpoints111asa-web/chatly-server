// Chatly server: message relay + call signaling + Google sign-in + accounts + broadcast channels.
// Run: npm install && npm start      (PORT is respected)
// Env (all optional):
//   GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET   enable "Continue with Google" (OAuth code flow + GIS ID tokens)
//   SESSION_SECRET    secret used to sign legacy tokens (defaults to GOOGLE_CLIENT_SECRET or a dev value)
//   PUBLIC_URL        e.g. https://chatly.onrender.com (needed for Google OAuth redirect)
//   REQUIRE_GOOGLE=1  only allow verified Google users
//   TURN_URL, TURN_USER, TURN_PASS   your own TURN server for calls across strict networks
// Data: accounts, sessions and channels are stored in ./data/db.json (created on first write).
//       On free Render hosting the disk is ephemeral, so accounts/channels reset if the
//       service restarts or redeploys. For durable data attach a Render Disk or an external DB.
const { WebSocketServer } = require('ws');
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');
const E = process.env;

/* ---------------- persistent store (JSON file) ---------------- */
const DATA_DIR = path.join(__dirname, 'data');
const DB_PATH = path.join(DATA_DIR, 'db.json');
let DB = { users: {}, sessions: [], channels: [], channelMsgs: {}, config: {}, reports: [] };
try { const raw = fs.readFileSync(DB_PATH, 'utf8'); const p = JSON.parse(raw); if (p && typeof p === 'object') DB = Object.assign(DB, p); } catch (e) { /* first run */ }
let saveT = null;
function saveDB() { clearTimeout(saveT); saveT = setTimeout(() => { try { fs.mkdirSync(DATA_DIR, { recursive: true }); const tmp = DB_PATH + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(DB)); fs.renameSync(tmp, DB_PATH); } catch (e) { console.error('db save failed', e.message); } }, 200); }
function saveDBNow() { try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(DB_PATH, JSON.stringify(DB)); } catch (e) { console.error('db save failed', e.message); } }

const SECRET = E.SESSION_SECRET || E.GOOGLE_CLIENT_SECRET || 'chatly-dev-secret';
const sign = n => crypto.createHmac('sha256', SECRET).update(n).digest('hex').slice(0, 32);
const sha = x => crypto.createHash('sha256').update(String(x)).digest('hex');
const base = () => (E.PUBLIC_URL || '').replace(/\/$/, '');
const googleClientId = () => E.GOOGLE_CLIENT_ID || DB.config.googleClientId || null;
const rid = () => crypto.randomBytes(12).toString('hex');
const cleanName = s => String(s || '').toLowerCase().replace(/[^a-z0-9._-]/g, '').slice(0, 30);
function hashPass(pw, salt) { return crypto.scryptSync(String(pw), salt, 64).toString('hex'); }
function newSession(user, ua) {
  const token = crypto.randomBytes(24).toString('hex');
  const s = { id: rid(), user, hash: sha(token), created: Date.now(), lastSeen: Date.now(), ua: String(ua || '').slice(0, 120) };
  DB.sessions.push(s); saveDB();
  return { session: s, token };
}
function findSession(token) {
  if (!token) return null;
  const h = sha(token);
  const s = DB.sessions.find(x => x.hash === h);
  if (!s) return null;
  if (!DB.users[s.user]) return null;
  s.lastSeen = Date.now(); saveDB();
  return s;
}
function publicUser(u) { return { name: u.name, display: u.display || u.name, photo: u.photo || null, email: u.email || null, google: !!u.googleEmail }; }
function sendJSON(r, code, obj) { const b = JSON.stringify(obj); r.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-cache', 'access-control-allow-origin': '*' }); r.end(b); }
function readBody(q) {
  return new Promise((res, rej) => {
    let b = ''; q.on('data', c => { b += c; if (b.length > 65536) { q.destroy(); rej(new Error('too large')); } });
    q.on('end', () => { try { res(b ? JSON.parse(b) : {}); } catch (e) { rej(new Error('bad json')); } });
    q.on('error', rej);
  });
}
function authOf(q, body) {
  const h = q.headers.authorization || '';
  const tok = (body && body.token) || (h.startsWith('Bearer ') ? h.slice(7) : null) || null;
  const s = findSession(tok);
  return s ? { session: s, user: DB.users[s.user] } : null;
}

/* ---------------- Google ID-token verification (GIS) ---------------- */
async function verifyGoogleIdToken(idToken) {
  const cid = googleClientId();
  if (!cid) throw new Error('google not configured');
  const info = await (await fetch('https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(idToken))).json();
  if (info.error || info.error_description) throw new Error('invalid token');
  if (info.aud !== cid) throw new Error('wrong audience');
  if (info.iss !== 'accounts.google.com' && info.iss !== 'https://accounts.google.com') throw new Error('wrong issuer');
  if (Number(info.exp) * 1000 < Date.now()) throw new Error('expired token');
  if (!info.email || info.email_verified !== 'true') throw new Error('email not verified');
  return info;
}
function linkGoogleUser(info) {
  const email = String(info.email).toLowerCase();
  let baseName = cleanName(email.split('@')[0]) || 'user';
  let name = baseName;
  // Link to an existing account with the same verified email, or create one.
  for (const u of Object.values(DB.users)) if (u.googleEmail === email) { name = u.name; break; }
  let n = 1;
  while (DB.users[name] && DB.users[name].googleEmail !== email) { name = (baseName + n).slice(0, 30); n++; }
  let u = DB.users[name];
  if (!u) { u = { name, display: info.name || name, photo: info.picture || null, email, googleEmail: email, created: Date.now() }; DB.users[name] = u; }
  else { u.googleEmail = email; u.email = email; if (info.picture) u.photo = info.picture; if (info.name) u.display = info.name; }
  saveDB();
  return u;
}

/* ---------------- channels ---------------- */
function channelById(id) { return DB.channels.find(c => c.id === id); }
function channelPublic(c, me) { return { id: c.id, handle: c.handle, name: c.name, desc: c.desc || '', public: !!c.public, admin: c.admin, subs: (c.subs || []).length, created: c.created, joined: me ? (c.subs || []).includes(me) : false, isAdmin: me ? c.admin === me : false }; }
function broadcastToRoom(room, obj) { for (const c of wss.clients) if (c.readyState === 1 && rooms.get(room) && rooms.get(room).has(c)) c.send(JSON.stringify(obj)); }

/* ---------------- HTTP server ---------------- */
const server = http.createServer(async (q, r) => {
  const u = new URL(q.url, 'http://x');
  if (q.method === 'OPTIONS' && u.pathname.startsWith('/api/')) { r.writeHead(204, { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET,POST,OPTIONS', 'access-control-allow-headers': 'content-type,authorization' }); return r.end(); }
  try {
    // --- public config ---
    if (u.pathname === '/api/config' && q.method === 'GET') return sendJSON(r, 200, { google: !!googleClientId(), googleClientId: googleClientId(), requireGoogle: E.REQUIRE_GOOGLE === '1' });
    // --- Google Client ID setup (first-time setup is open on your own server; changing it later needs a signed-in session) ---
    if (u.pathname === '/api/config/google' && q.method === 'POST') {
      if (E.GOOGLE_CLIENT_ID) return sendJSON(r, 400, { error: 'Google Client ID is managed by the GOOGLE_CLIENT_ID environment variable.' });
      const body = await readBody(q);
      const cid = String(body.clientId || '').trim();
      if (!/\.apps\.googleusercontent\.com$/.test(cid)) return sendJSON(r, 400, { error: 'That does not look like a Google OAuth Client ID (it should end with .apps.googleusercontent.com).' });
      if (DB.config.googleClientId && DB.config.googleClientId !== cid) {
        const a = authOf(q, body);
        if (!a) return sendJSON(r, 401, { error: 'Sign in first to change the Google Client ID.' });
      }
      DB.config.googleClientId = cid; saveDBNow();
      return sendJSON(r, 200, { ok: true, googleClientId: cid });
    }
    // --- Google sign-in with an ID token (Google Identity Services) ---
    if (u.pathname === '/api/auth/google' && q.method === 'POST') {
      const body = await readBody(q);
      if (!body.idToken) return sendJSON(r, 400, { error: 'Missing ID token.' });
      let info; try { info = await verifyGoogleIdToken(body.idToken); } catch (e) { return sendJSON(r, 401, { error: 'Google verification failed: ' + e.message }); }
      const user = linkGoogleUser(info);
      const { token, session } = newSession(user.name, q.headers['user-agent']);
      return sendJSON(r, 200, { ok: true, token, sessionId: session.id, user: publicUser(user) });
    }
    // --- username/password accounts ---
    if (u.pathname === '/api/auth/signup' && q.method === 'POST') {
      const body = await readBody(q);
      const name = cleanName(body.name);
      const pw = String(body.password || '');
      if (name.length < 2) return sendJSON(r, 400, { error: 'Pick a name with at least 2 characters (letters, numbers, . _ -).' });
      if (pw.length < 6) return sendJSON(r, 400, { error: 'Password must be at least 6 characters.' });
      if (DB.users[name]) return sendJSON(r, 400, { error: 'That name is taken. Try another one.' });
      const salt = crypto.randomBytes(16).toString('hex');
      DB.users[name] = { name, display: String(body.display || name).slice(0, 40), photo: null, email: null, passHash: hashPass(pw, salt), salt, created: Date.now() };
      saveDBNow();
      const { token, session } = newSession(name, q.headers['user-agent']);
      return sendJSON(r, 200, { ok: true, token, sessionId: session.id, user: publicUser(DB.users[name]) });
    }
    if (u.pathname === '/api/auth/login' && q.method === 'POST') {
      const body = await readBody(q);
      const name = cleanName(body.name);
      const u2 = DB.users[name];
      if (!u2 || !u2.passHash || hashPass(body.password || '', u2.salt) !== u2.passHash) return sendJSON(r, 401, { error: 'Wrong name or password.' });
      const { token, session } = newSession(name, q.headers['user-agent']);
      return sendJSON(r, 200, { ok: true, token, sessionId: session.id, user: publicUser(u2) });
    }
    if (u.pathname === '/api/auth/logout' && q.method === 'POST') {
      const body = await readBody(q); const a = authOf(q, body);
      if (a) { DB.sessions = DB.sessions.filter(x => x.id !== a.session.id); saveDB(); }
      return sendJSON(r, 200, { ok: true });
    }
    if (u.pathname === '/api/auth/change-password' && q.method === 'POST') {
      const body = await readBody(q); const a = authOf(q, body);
      if (!a) return sendJSON(r, 401, { error: 'Sign in first.' });
      if (!a.user.passHash) return sendJSON(r, 400, { error: 'This account signs in with Google and has no password to change.' });
      if (hashPass(body.oldPassword || '', a.user.salt) !== a.user.passHash) return sendJSON(r, 400, { error: 'The current password is wrong.' });
      if (String(body.newPassword || '').length < 6) return sendJSON(r, 400, { error: 'The new password must be at least 6 characters.' });
      const salt = crypto.randomBytes(16).toString('hex');
      a.user.passHash = hashPass(body.newPassword, salt); a.user.salt = salt;
      DB.sessions = DB.sessions.filter(x => x.user !== a.user.name || x.id === a.session.id); saveDBNow();
      return sendJSON(r, 200, { ok: true, message: 'Password changed. Other devices were signed out.' });
    }
    if (u.pathname === '/api/sessions' && q.method === 'GET') {
      const a = authOf(q, { token: u.searchParams.get('token') });
      if (!a) return sendJSON(r, 401, { error: 'Sign in first.' });
      return sendJSON(r, 200, { sessions: DB.sessions.filter(x => x.user === a.user.name).map(x => ({ id: x.id, created: x.created, lastSeen: x.lastSeen, ua: x.ua, current: x.id === a.session.id })) });
    }
    if (u.pathname === '/api/sessions/revoke' && q.method === 'POST') {
      const body = await readBody(q); const a = authOf(q, body);
      if (!a) return sendJSON(r, 401, { error: 'Sign in first.' });
      DB.sessions = DB.sessions.filter(x => !(x.user === a.user.name && x.id === body.sessionId)); saveDB();
      return sendJSON(r, 200, { ok: true, signedOutSelf: body.sessionId === a.session.id });
    }
    // --- broadcast channels ---
    if (u.pathname === '/api/channels' && q.method === 'GET') {
      const a = authOf(q, { token: u.searchParams.get('token') });
      const me = a ? a.user.name : null;
      return sendJSON(r, 200, { channels: DB.channels.filter(c => c.public || (me && (c.subs || []).includes(me))).map(c => channelPublic(c, me)) });
    }
    if (u.pathname === '/api/channels' && q.method === 'POST') {
      const body = await readBody(q); const a = authOf(q, body);
      if (!a) return sendJSON(r, 401, { error: 'Sign in first.' });
      const name = String(body.name || '').trim().slice(0, 60);
      let handle = String(body.handle || '').trim().toLowerCase();
      if (!handle.startsWith('@')) handle = '@' + handle;
      if (name.length < 2) return sendJSON(r, 400, { error: 'Give the channel a name.' });
      if (!/^@[a-z0-9_]{3,30}$/.test(handle)) return sendJSON(r, 400, { error: 'Handle must be @ followed by 3-30 letters, numbers or _.' });
      if (DB.channels.some(c => c.handle === handle)) return sendJSON(r, 400, { error: 'That @handle is taken.' });
      const ch = { id: rid(), handle, name, desc: String(body.desc || '').slice(0, 200), public: body.public !== false, admin: a.user.name, subs: [a.user.name], created: Date.now() };
      DB.channels.push(ch); DB.channelMsgs[ch.id] = []; saveDBNow();
      return sendJSON(r, 200, { ok: true, channel: channelPublic(ch, a.user.name) });
    }
    if (u.pathname === '/api/channels/join' && q.method === 'POST') {
      const body = await readBody(q); const a = authOf(q, body);
      if (!a) return sendJSON(r, 401, { error: 'Sign in first.' });
      const ch = channelById(String(body.id || ''));
      if (!ch) return sendJSON(r, 404, { error: 'Channel not found.' });
      ch.subs = ch.subs || []; if (!ch.subs.includes(a.user.name)) ch.subs.push(a.user.name); saveDB();
      return sendJSON(r, 200, { ok: true, channel: channelPublic(ch, a.user.name) });
    }
    if (u.pathname === '/api/channels/leave' && q.method === 'POST') {
      const body = await readBody(q); const a = authOf(q, body);
      if (!a) return sendJSON(r, 401, { error: 'Sign in first.' });
      const ch = channelById(String(body.id || ''));
      if (ch) { ch.subs = (ch.subs || []).filter(x => x !== a.user.name); saveDB(); }
      return sendJSON(r, 200, { ok: true });
    }
    const cm = u.pathname.match(/^\/api\/channels\/([a-z0-9]+)\/(messages|post)$/);
    if (cm) {
      const ch = channelById(cm[1]);
      if (!ch) return sendJSON(r, 404, { error: 'Channel not found.' });
      if (cm[2] === 'messages' && q.method === 'GET') {
        const a = authOf(q, { token: u.searchParams.get('token') });
        const me = a ? a.user.name : null;
        if (!ch.public && !(me && (ch.subs || []).includes(me))) return sendJSON(r, 403, { error: 'This channel is private.' });
        return sendJSON(r, 200, { channel: channelPublic(ch, me), messages: (DB.channelMsgs[ch.id] || []).slice(-100) });
      }
      if (cm[2] === 'post' && q.method === 'POST') {
        const body = await readBody(q); const a = authOf(q, body);
        if (!a) return sendJSON(r, 401, { error: 'Sign in first.' });
        if (ch.admin !== a.user.name) return sendJSON(r, 403, { error: 'Only channel admins can post in this channel.' });
        const text = String(body.text || '').slice(0, 4000);
        if (!text.trim()) return sendJSON(r, 400, { error: 'Write something first.' });
        const msg = { id: rid(), from: a.user.name, text, ts: Date.now() };
        DB.channelMsgs[ch.id] = DB.channelMsgs[ch.id] || []; DB.channelMsgs[ch.id].push(msg);
        if (DB.channelMsgs[ch.id].length > 200) DB.channelMsgs[ch.id] = DB.channelMsgs[ch.id].slice(-200);
        saveDB();
        broadcastToRoom('ch:' + ch.id, { t: 'msg', room: 'ch:' + ch.id, id: msg.id, from: msg.from, text: msg.text, ts: msg.ts });
        return sendJSON(r, 200, { ok: true, message: msg });
      }
    }
    if (u.pathname === '/api/health') return sendJSON(r, 200, { ok: true, online: [...wss.clients].filter(c => c.user && c.readyState === 1).length });
    // --- Google OAuth code flow (kept from v4; used by the mobile app deep link) ---
    if (u.pathname === '/auth/start' && googleClientId()) {
      const p = new URLSearchParams({ client_id: googleClientId(), redirect_uri: base() + '/auth/cb', response_type: 'code', scope: 'openid email profile', prompt: 'select_account' });
      r.writeHead(302, { Location: 'https://accounts.google.com/o/oauth2/v2/auth?' + p }); return r.end();
    }
    if (u.pathname === '/auth/cb' && googleClientId()) {
      try {
        const t = await (await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ code: u.searchParams.get('code'), client_id: googleClientId(), client_secret: E.GOOGLE_CLIENT_SECRET, redirect_uri: base() + '/auth/cb', grant_type: 'authorization_code' }) })).json();
        const info = await (await fetch('https://openidconnect.googleapis.com/v1/userinfo', { headers: { authorization: 'Bearer ' + t.access_token } })).json();
        if (!info.email) throw new Error('no email');
        linkGoogleUser(info);
        const name = info.email.split('@')[0].toLowerCase().replace(/[^a-z0-9._-]/g, '').slice(0, 30);
        const dest = 'chatly://auth?' + new URLSearchParams({ name, display: info.name || name, token: sign(name) });
        r.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        return r.end('<meta name=viewport content="width=device-width"><body style="font-family:sans-serif;text-align:center;padding:40px;background:#0b141a;color:#fff"><h2>Signed in ✅</h2><p>Opening Chatly…</p><a style="color:#25d366" href="' + dest + '">Tap here if the app does not open</a><script>location.href=' + JSON.stringify(dest) + '</script>');
      } catch (e) { r.writeHead(500); return r.end('Sign-in failed'); }
    }
    if (u.pathname === '/' || u.pathname === '/index.html') { try { const f = fs.readFileSync(path.join(__dirname, 'index.html')); r.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache' }); return r.end(f); } catch (e) { } }
    r.writeHead(200); r.end('Chatly server OK');
  } catch (e) { try { sendJSON(r, 500, { error: 'Server error: ' + e.message }); } catch (e2) { } }
});
const wss = new WebSocketServer({ server, maxPayload: 3 * 1024 * 1024 });
const claims = new Map(); // name -> key hash (memory; resets when the free server restarts)
const queue = new Map(); // user -> [msg] for offline DM recipients (memory only)
const online = u => { for (const c of wss.clients) if (c.user === u && c.readyState === 1) return true; return false; };
const presence = (ws, on) => { for (const [room, set] of rooms) if (set.has(ws)) for (const c of set) if (c !== ws && c.readyState === 1) c.send(JSON.stringify({ t: 'pres', room, user: ws.user, on })); };
const rooms = new Map();
const known = new Set(); // every name that ever connected since the server started
const pending = new Map(); // user -> invites waiting for them (memory only)
const blocks = new Map(); // blocker -> Set(blocked names), memory only (clients re-sync on connect)
const isBlockedBy = (blocker, name) => !!(blocks.get(blocker) && blocks.get(blocker).has(name));
function peopleListFor(me) {
  const out = new Map();
  for (const u of Object.values(DB.users)) out.set(u.name, { name: u.name, display: u.display || u.name, online: online(u.name) });
  for (const n of known) if (!out.has(n)) out.set(n, { name: n, display: n, online: online(n) });
  return [...out.values()].filter(p => p.name !== me).sort((a, b) => (b.online - a.online) || a.name.localeCompare(b.name)).slice(0, 100);
}
function roomMemberNames(room) {
  const set = rooms.get(room); if (!set) return [];
  return [...new Set([...set].filter(c => c.user && c.readyState === 1).map(c => c.user))];
}
function broadcastMembers(room) {
  const set = rooms.get(room); if (!set) return;
  const payload = JSON.stringify({ t: 'members', room, members: roomMemberNames(room) });
  for (const c of set) if (c.readyState === 1) c.send(payload);
}
const leaveAll = ws => { for (const s of rooms.values()) s.delete(ws); };
const ice = () => { const l = [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302'] }];
  if (E.TURN_URL) l.push({ urls: [E.TURN_URL], username: E.TURN_USER, credential: E.TURN_PASS });
  else l.push({ urls: ['turn:openrelay.metered.ca:80', 'turn:openrelay.metered.ca:443', 'turn:openrelay.metered.ca:443?transport=tcp'], username: 'openrelayproject', credential: 'openrelayproject' }); // public shared relay, best effort
  return l; };
wss.on('connection', ws => {
  ws.alive = true; ws.on('pong', () => ws.alive = true);
  ws.on('message', raw => {
    let m; try { m = JSON.parse(raw.toString()); } catch { return; }
    if (m.t === 'hello') {
      const user = String(m.user || '').slice(0, 30).toLowerCase();
      // Session token (account / Google sign-in) takes precedence.
      if (m.token) { const s = findSession(m.token); if (s && DB.users[s.user]) { ws.user = s.user; ws.sessionId = s.id; ws.verified = true; known.add(ws.user); ws.send(JSON.stringify({ t: 'cfg', ice: ice(), google: !!googleClientId(), googleClientId: googleClientId(), verified: true })); return; } /* invalid token: fall through to legacy name+key */ }
      const ok = m.token && m.token === sign(user);
      if (E.REQUIRE_GOOGLE === '1' && !ok) { ws.send(JSON.stringify({ t: 'authfail' })); return ws.close(); }
      if (!user) return ws.close();
      if (!ok && m.key) { const h = sha(m.key); if (claims.has(user) && claims.get(user) !== h) { ws.send(JSON.stringify({ t: 'nametaken' })); return ws.close(); } claims.set(user, h); }
      ws.user = user; ws.verified = !!ok; known.add(user);
      for (const iv of (pending.get(user) || [])) ws.send(JSON.stringify(iv)); pending.delete(user);
      ws.send(JSON.stringify({ t: 'cfg', ice: ice(), google: !!googleClientId(), googleClientId: googleClientId(), verified: ws.verified })); return;
    }
    if (!ws.user) return;
    if (m.t === 'exists') { const n = String(m.name || '').toLowerCase().slice(0, 30); ws.send(JSON.stringify({ t: 'exists', name: n, ok: known.has(n) || online(n) || !!DB.users[n] })); return; }
    if (m.t === 'people') { ws.send(JSON.stringify({ t: 'people', people: peopleListFor(ws.user) })); return; }
    if (m.t === 'block') {
      const target = String(m.user || '').toLowerCase().slice(0, 30);
      if (target && target !== ws.user) {
        if (!blocks.has(ws.user)) blocks.set(ws.user, new Set());
        if (m.on) blocks.get(ws.user).add(target); else blocks.get(ws.user).delete(target);
      }
      return;
    }
    if (m.t === 'report') {
      const target = String(m.user || '').toLowerCase().slice(0, 30);
      if (target && target !== ws.user) {
        DB.reports = Array.isArray(DB.reports) ? DB.reports : [];
        DB.reports.push({ from: ws.user, user: target, ts: Date.now() });
        if (DB.reports.length > 500) DB.reports = DB.reports.slice(-500);
        saveDB();
      }
      ws.send(JSON.stringify({ t: 'report-ok' }));
      return;
    }
    if (m.t === 'leave') {
      const room = String(m.room || '').slice(0, 60);
      const set = rooms.get(room);
      if (set) { set.delete(ws); broadcastMembers(room); }
      return;
    }
    if (m.t === 'invite') {
      const to = String(m.to || '').toLowerCase().slice(0, 30), room = String(m.room || '').slice(0, 60);
      if (!to || !(room.startsWith('room:') || room.startsWith('ch:') || (room.startsWith('dm:') && room.split(':').includes(ws.user) && room.split(':').includes(to)))) return;
      const iv = { t: 'invite', from: ws.user, room }; let sent = false;
      for (const c of wss.clients) if (c.user === to && c.readyState === 1) { c.send(JSON.stringify(iv)); sent = true; }
      if (!sent) { const l = pending.get(to) || []; if (l.length < 50) l.push(iv); pending.set(to, l); }
      return;
    }
    if (m.t === 'join') {
      const room = String(m.room).slice(0, 60);
      if (room.startsWith('ch:')) {
        const ch = channelById(room.slice(3));
        if (!ch) { ws.send(JSON.stringify({ t: 'chan-denied', room })); return; }
        if (!ch.public && !(ch.subs || []).includes(ws.user)) { ws.send(JSON.stringify({ t: 'chan-denied', room })); return; }
        if (!rooms.has(room)) rooms.set(room, new Set()); rooms.get(room).add(ws);
        ws.send(JSON.stringify({ t: 'chaninfo', room, channel: channelPublic(ch, ws.user) }));
        broadcastMembers(room);
        return;
      }
      if (!rooms.has(room)) rooms.set(room, new Set()); rooms.get(room).add(ws);
      const q = queue.get(ws.user); if (q) { const keep = []; for (const x of q) { if (x.room === room) ws.send(JSON.stringify(x)); else keep.push(x); } keep.length ? queue.set(ws.user, keep) : queue.delete(ws.user); }
      for (const c of rooms.get(room)) if (c !== ws && c.readyState === 1) { ws.send(JSON.stringify({ t: 'pres', room, user: c.user, on: true })); c.send(JSON.stringify({ t: 'pres', room, user: ws.user, on: true })); }
      broadcastMembers(room);
      return; }
    const room = String(m.room || '').slice(0, 60); const set = rooms.get(room);
    if (!set || !set.has(ws)) return;
    if (m.t === 'msg') {
      // Broadcast channels are admin-only for posting; subscribers are read-only.
      if (room.startsWith('ch:')) {
        const ch = channelById(room.slice(3));
        if (!ch || ch.admin !== ws.user) { ws.send(JSON.stringify({ t: 'chan-readonly', room })); return; }
        const msg = { id: String(m.id || rid()), from: ws.user, text: String(m.text || '').slice(0, 4000), ts: Date.now() };
        DB.channelMsgs[ch.id] = DB.channelMsgs[ch.id] || []; DB.channelMsgs[ch.id].push(msg);
        if (DB.channelMsgs[ch.id].length > 200) DB.channelMsgs[ch.id] = DB.channelMsgs[ch.id].slice(-200);
        saveDB();
        for (const c of set) if (c !== ws && c.readyState === 1) c.send(JSON.stringify({ t: 'msg', room, id: msg.id, from: msg.from, text: msg.text, ts: msg.ts }));
        ws.send(JSON.stringify({ t: 'sent', room, id: msg.id }));
        return;
      }
      m.from = ws.user; m.ts = Date.now(); m.text = String(m.text || '').slice(0, 4000); if (m.data && String(m.data).length > 2800000) return;
      if (room.startsWith('dm:')) { const other = room.split(':').slice(1).find(n => n !== ws.user); if (other && isBlockedBy(other, ws.user)) { ws.send(JSON.stringify({ t: 'sent', room, id: m.id })); return; } }
      for (const c of set) if (c !== ws && c.readyState === 1) c.send(JSON.stringify(m));
      if (room.startsWith('dm:')) { const other = room.split(':').slice(1).find(n => n !== ws.user); if (other && !online(other)) { const l = queue.get(other) || []; if (l.length < 200) l.push(m); queue.set(other, l); } }
      ws.send(JSON.stringify({ t: 'sent', room, id: m.id }));
    } else if (['typing', 'react', 'dlv', 'del', 'sig', 'read', 'edit'].includes(m.t)) {
      if (room.startsWith('ch:') && ['typing', 'react'].includes(m.t)) { /* subscribers may react/typing in channels */ }
      m.from = ws.user;
      for (const c of set) if (c !== ws && c.readyState === 1) c.send(JSON.stringify(m));
    }
  });
  ws.on('close', () => { const joined = [...rooms.entries()].filter(([, set]) => set.has(ws)).map(([room]) => room); presence(ws, false); leaveAll(ws); for (const room of joined) broadcastMembers(room); });
});
setInterval(() => wss.clients.forEach(c => { if (!c.alive) return c.terminate(); c.alive = false; c.ping(); }), 30000);
server.listen(E.PORT || 8080, () => console.log('Chatly server listening on port ' + (E.PORT || 8080)));
