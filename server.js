// Chatly server: message relay + call signaling + optional Google sign-in.
// Run: npm install && npm start      (PORT is respected)
// Env (all optional):
//   GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET   enable "Continue with Google"
//   PUBLIC_URL        e.g. https://chatly.onrender.com (needed for Google sign-in redirect)
//   REQUIRE_GOOGLE=1  only allow verified Google users
//   TURN_URL, TURN_USER, TURN_PASS   your own TURN server for calls across strict networks
const { WebSocketServer } = require('ws');
const http = require('http');
const crypto = require('crypto');
const { URL } = require('url');
const E = process.env;
const SECRET = E.SECRET || E.GOOGLE_CLIENT_SECRET || 'chatly-dev-secret';
const sign = n => crypto.createHmac('sha256', SECRET).update(n).digest('hex').slice(0, 32);
const base = () => (E.PUBLIC_URL || '').replace(/\/$/, '');

const server = http.createServer(async (q, r) => {
  const u = new URL(q.url, 'http://x');
  if (u.pathname === '/auth/start' && E.GOOGLE_CLIENT_ID) {
    const p = new URLSearchParams({ client_id: E.GOOGLE_CLIENT_ID, redirect_uri: base() + '/auth/cb', response_type: 'code', scope: 'openid email profile', prompt: 'select_account' });
    r.writeHead(302, { Location: 'https://accounts.google.com/o/oauth2/v2/auth?' + p }); return r.end();
  }
  if (u.pathname === '/auth/cb' && E.GOOGLE_CLIENT_ID) {
    try {
      const t = await (await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ code: u.searchParams.get('code'), client_id: E.GOOGLE_CLIENT_ID, client_secret: E.GOOGLE_CLIENT_SECRET, redirect_uri: base() + '/auth/cb', grant_type: 'authorization_code' }) })).json();
      const info = await (await fetch('https://openidconnect.googleapis.com/v1/userinfo', { headers: { authorization: 'Bearer ' + t.access_token } })).json();
      if (!info.email) throw new Error('no email');
      const name = info.email.split('@')[0].toLowerCase().replace(/[^a-z0-9._-]/g, '').slice(0, 30);
      const dest = 'chatly://auth?' + new URLSearchParams({ name, display: info.name || name, token: sign(name) });
      r.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      return r.end('<meta name=viewport content="width=device-width"><body style="font-family:sans-serif;text-align:center;padding:40px;background:#0b141a;color:#fff"><h2>Signed in ✅</h2><p>Opening Chatly…</p><a style="color:#25d366" href="' + dest + '">Tap here if the app does not open</a><script>location.href=' + JSON.stringify(dest) + '</script>');
    } catch (e) { r.writeHead(500); return r.end('Sign-in failed'); }
  }
  if (u.pathname === '/' || u.pathname === '/index.html') { try { const f = require('fs').readFileSync(require('path').join(__dirname, 'index.html')); r.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache' }); return r.end(f); } catch (e) { } }
  r.writeHead(200); r.end('Chatly server OK');
});
const wss = new WebSocketServer({ server, maxPayload: 3 * 1024 * 1024 });
const claims = new Map(); // name -> key hash (memory; resets when the free server restarts)
const queue = new Map(); // user -> [msg] for offline DM recipients (memory only)
const sha = x => crypto.createHash('sha256').update(String(x)).digest('hex');
const online = u => { for (const c of wss.clients) if (c.user === u && c.readyState === 1) return true; return false; };
const presence = (ws, on) => { for (const [room, set] of rooms) if (set.has(ws)) for (const c of set) if (c !== ws && c.readyState === 1) c.send(JSON.stringify({ t: 'pres', room, user: ws.user, on })); };
const rooms = new Map();
const known = new Set(); // every name that ever connected since the server started
const pending = new Map(); // user -> invites waiting for them (memory only)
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
      const ok = m.token && m.token === sign(user);
      if (E.REQUIRE_GOOGLE === '1' && !ok) { ws.send(JSON.stringify({ t: 'authfail' })); return ws.close(); }
      if (!user) return ws.close();
      if (!ok && m.key) { const h = sha(m.key); if (claims.has(user) && claims.get(user) !== h) { ws.send(JSON.stringify({ t: 'nametaken' })); return ws.close(); } claims.set(user, h); }
      ws.user = user; ws.verified = !!ok; known.add(user);
      for (const iv of (pending.get(user) || [])) ws.send(JSON.stringify(iv)); pending.delete(user);
      ws.send(JSON.stringify({ t: 'cfg', ice: ice(), google: !!E.GOOGLE_CLIENT_ID, verified: ws.verified })); return;
    }
    if (!ws.user) return;
    if (m.t === 'exists') { const n = String(m.name || '').toLowerCase().slice(0, 30); ws.send(JSON.stringify({ t: 'exists', name: n, ok: known.has(n) || online(n) })); return; }
    if (m.t === 'invite') {
      const to = String(m.to || '').toLowerCase().slice(0, 30), room = String(m.room || '').slice(0, 60);
      if (!to || !room.startsWith('dm:') || !room.split(':').includes(ws.user) || !room.split(':').includes(to)) return;
      const iv = { t: 'invite', from: ws.user, room }; let sent = false;
      for (const c of wss.clients) if (c.user === to && c.readyState === 1) { c.send(JSON.stringify(iv)); sent = true; }
      if (!sent) { const l = pending.get(to) || []; if (l.length < 50) l.push(iv); pending.set(to, l); }
      return;
    }
    if (m.t === 'join') { const room = String(m.room).slice(0, 60); if (!rooms.has(room)) rooms.set(room, new Set()); rooms.get(room).add(ws);
      const q = queue.get(ws.user); if (q) { const keep = []; for (const x of q) { if (x.room === room) ws.send(JSON.stringify(x)); else keep.push(x); } keep.length ? queue.set(ws.user, keep) : queue.delete(ws.user); }
      for (const c of rooms.get(room)) if (c !== ws && c.readyState === 1) { ws.send(JSON.stringify({ t: 'pres', room, user: c.user, on: true })); c.send(JSON.stringify({ t: 'pres', room, user: ws.user, on: true })); }
      return; }
    const room = String(m.room || '').slice(0, 60); const set = rooms.get(room);
    if (!set || !set.has(ws)) return;
    if (m.t === 'msg') {
      m.from = ws.user; m.ts = Date.now(); m.text = String(m.text || '').slice(0, 4000); if (m.data && String(m.data).length > 2800000) return;
      for (const c of set) if (c !== ws && c.readyState === 1) c.send(JSON.stringify(m));
      if (room.startsWith('dm:')) { const other = room.split(':').slice(1).find(n => n !== ws.user); if (other && !online(other)) { const l = queue.get(other) || []; if (l.length < 200) l.push(m); queue.set(other, l); } }
      ws.send(JSON.stringify({ t: 'sent', room, id: m.id }));
    } else if (['typing', 'react', 'dlv', 'del', 'sig', 'read', 'edit'].includes(m.t)) {
      m.from = ws.user;
      for (const c of set) if (c !== ws && c.readyState === 1) c.send(JSON.stringify(m));
    }
  });
  ws.on('close', () => { presence(ws, false); leaveAll(ws); });
});
setInterval(() => wss.clients.forEach(c => { if (!c.alive) return c.terminate(); c.alive = false; c.ping(); }), 30000);
server.listen(E.PORT || 8080, () => console.log('Chatly server listening'));
