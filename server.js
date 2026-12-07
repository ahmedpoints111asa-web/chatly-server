// Chatly server: message relay + call signaling + Google sign-in + accounts + broadcast channels.
// Run: npm install && npm start      (PORT is respected)
// Env:
//   SESSION_SECRET    REQUIRED in production (NODE_ENV=production): the server
//                     refuses to start without it. Render generates one
//                     automatically (see render.yaml). Never deploy with the
//                     old built-in default secret.
//   GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET   enable "Continue with Google" (OAuth code flow + GIS ID tokens)
//   PUBLIC_URL        e.g. https://chatly.onrender.com (needed for Google OAuth redirect;
//                     also the only cross-origin origin allowed by CORS)
//   REQUIRE_GOOGLE=1  only allow verified Google users
//   TURN_URL, TURN_USER, TURN_PASS   your own TURN server for calls across strict networks
//                     (free option: run coturn on an Oracle Cloud Always Free
//                     VM — see coturn/README.md; otherwise a free shared
//                     public TURN (OpenRelay) is used, best effort)
//   VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY, VAPID_SUBJECT
//                     Web Push keys for true push notifications with the tab
//                     fully closed (free). Generate once:
//                     npx web-push generate-vapid-keys
//                     Without them, push is disabled and missed calls are
//                     still recorded and shown on next open.
//   MONGODB_URI       OPTIONAL free persistent storage: a MongoDB Atlas M0 (free tier,
//                     512 MB, no card) connection string. When set, the DB is stored
//                     as one document in the "chatly" collection instead of db.json,
//                     so accounts/friends/stories survive Render restarts. When unset
//                     (or MongoDB is unreachable) the server falls back to db.json.
// Data: accounts, sessions, channels and stories are stored in $CHATLY_DATA_DIR/db.json
//       (default ./data/db.json). On free Render hosting the disk is ephemeral, so data
//       resets on restart/redeploy unless MONGODB_URI is set (free, recommended) or
//       CHATLY_DATA_DIR points at a persistent disk (paid Render Disk) or an external DB.
//       NOTE: DM message history is NOT stored server-side by design — it lives in
//       each device's localStorage/IndexedDB only. That is out of scope for this fix.
const { WebSocketServer } = require('ws');
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');
const E = process.env;

/* ---------------- persistent store ----------------
   Default: ./data/db.json (local JSON file).
   FREE PERSISTENT OPTION (recommended on the Render free plan, where the
   disk is ephemeral and db.json resets on every restart/redeploy): set
   MONGODB_URI to a free MongoDB Atlas M0 connection string (512 MB free,
   no card needed — setup steps in README.md). The whole DB stays in
   memory exactly as before and is persisted as ONE document in the
   "chatly" collection (doc _id "main"). If MONGODB_URI is unset or
   MongoDB is unreachable, the server falls back to db.json automatically
   — nothing breaks. No other code changes are needed: saveDB/saveDBNow
   keep working the same way in both modes. */
const DATA_DIR = process.env.CHATLY_DATA_DIR || path.join(__dirname, 'data');
const DB_PATH = path.join(DATA_DIR, 'db.json');
const DEFAULT_DB = { users: {}, sessions: [], channels: [], channelMsgs: {}, config: {}, reports: [], stories: [], friendships: [], friendRequests: [], blockedBy: {}, guestClaims: {}, missedCalls: {}, pushSubs: {} };
let DB = JSON.parse(JSON.stringify(DEFAULT_DB));
let mongoClient = null, mongoColl = null;
function loadFileStore() { try { const raw = fs.readFileSync(DB_PATH, 'utf8'); const p = JSON.parse(raw); if (p && typeof p === 'object') DB = Object.assign(DB, p); } catch (e) { /* first run */ } }
async function loadStore() {
  if (E.MONGODB_URI) {
    try {
      const { MongoClient } = require('mongodb');
      mongoClient = new MongoClient(E.MONGODB_URI, { serverSelectionTimeoutMS: 8000 });
      await mongoClient.connect();
      mongoColl = mongoClient.db().collection('chatly');
      const doc = await mongoColl.findOne({ _id: 'main' });
      if (doc && doc.data && typeof doc.data === 'object') DB = Object.assign(DB, doc.data);
      console.log('Chatly store: MongoDB Atlas (persistent, free M0)');
      return;
    } catch (e) { console.warn('Chatly store: MongoDB unavailable (' + e.message + ') — falling back to db.json'); mongoClient = null; mongoColl = null; }
  }
  loadFileStore();
  console.log('Chatly store: db.json' + (E.MONGODB_URI ? ' (MongoDB fallback)' : ' (ephemeral on free Render — set MONGODB_URI for free persistent storage, see README.md)'));
}
function persistFile() { try { fs.mkdirSync(DATA_DIR, { recursive: true }); const tmp = DB_PATH + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(DB)); fs.renameSync(tmp, DB_PATH); } catch (e) { console.error('db save failed', e.message); } }
function persistFileNow() { try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(DB_PATH, JSON.stringify(DB)); } catch (e) { console.error('db save failed', e.message); } }
function persistMongo() { if (!mongoColl) return; mongoColl.updateOne({ _id: 'main' }, { $set: { data: DB, updated: new Date() } }, { upsert: true }).catch(e => console.error('mongo save failed', e.message)); }
let saveT = null;
function saveDB() { clearTimeout(saveT); saveT = setTimeout(() => { if (mongoColl) persistMongo(); else persistFile(); }, 200); }
function saveDBNow() { if (mongoColl) persistMongo(); else persistFileNow(); }

/* Session signing secret. In production SESSION_SECRET is REQUIRED — the
   server refuses to start without it, because the old built-in default
   ('chatly-dev-secret') is public in the repo and the old legacy
   sign(name) token path (removed below) let anyone forge a login token
   for any user. In dev (NODE_ENV != 'production') a fallback is allowed,
   loudly. Render generates SESSION_SECRET automatically (render.yaml). */
const IS_PROD = E.NODE_ENV === 'production';
let SECRET;
if (E.SESSION_SECRET) SECRET = E.SESSION_SECRET;
else if (IS_PROD) { console.error('FATAL: SESSION_SECRET environment variable is required in production. Set it on Render (render.yaml generates one automatically) and redeploy.'); process.exit(1); }
else { SECRET = E.GOOGLE_CLIENT_SECRET || 'chatly-dev-secret'; console.warn('WARNING: running without SESSION_SECRET — using a dev fallback secret. Never deploy like this: anyone could forge login tokens.'); }
const sha = x => crypto.createHash('sha256').update(String(x)).digest('hex');
const base = () => (E.PUBLIC_URL || '').replace(/\/$/, '');
const googleClientId = () => E.GOOGLE_CLIENT_ID || null; // env only — never from the API (see /api/config/google below)
const rid = () => crypto.randomBytes(12).toString('hex');
const cleanName = s => String(s || '').toLowerCase().replace(/[^\p{L}\p{N}._-]/gu, '').slice(0, 30);
function hashPass(pw, salt) { return crypto.scryptSync(String(pw), salt, 64).toString('hex'); }
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // sessions expire after 30 days
function newSession(user, ua) {
  const token = crypto.randomBytes(24).toString('hex');
  const s = { id: rid(), user, hash: sha(token), created: Date.now(), lastSeen: Date.now(), expires: Date.now() + SESSION_TTL_MS, ua: String(ua || '').slice(0, 120) };
  DB.sessions.push(s); saveDB();
  return { session: s, token };
}
function findSession(token) {
  if (!token) return null;
  const h = sha(token);
  const s = DB.sessions.find(x => x.hash === h);
  if (!s) return null;
  if (!s.expires) s.expires = (s.lastSeen || s.created || Date.now()) + SESSION_TTL_MS; // sessions created before expiry existed
  if (s.expires < Date.now()) { DB.sessions = DB.sessions.filter(x => x !== s); saveDB(); return null; }
  if (!DB.users[s.user]) return null;
  s.lastSeen = Date.now(); saveDB();
  return s;
}
// Periodic cleanup of expired sessions (a stolen token stops working after 30 days at most).
setInterval(() => { const n = DB.sessions.length; DB.sessions = DB.sessions.filter(x => !x.expires || x.expires > Date.now()); if (DB.sessions.length !== n) saveDB(); }, 60 * 60 * 1000);
function publicUser(u) { return { name: u.name, display: u.display || u.name, photo: u.photo || null, bio: u.bio || '', email: u.email || null, google: !!u.googleEmail, usernameChosen: !!u.usernameChosen, needsUsername: !!u.googleEmail && !u.usernameChosen }; }
const RESERVED_NAMES = new Set(['bot', 'chatly', 'admin', 'system', 'support']);
function usernameError(name, exceptName) {
  if (!/^[a-z0-9._-]{3,30}$/.test(name)) return 'Username must be 3-30 characters: lowercase letters, numbers, dot, underscore or dash.';
  if (RESERVED_NAMES.has(name)) return 'That username is reserved. Try another one.';
  if (DB.users[name] && name !== exceptName) return 'That username is taken. Try another one.';
  return null;
}
function pruneStories() { const cut = Date.now() - 24 * 60 * 60 * 1000; DB.stories = (Array.isArray(DB.stories) ? DB.stories : []).filter(x => x && x.ts > cut); return DB.stories; }
function publicStory(x, me) { return { id: x.id, from: x.from, display: x.display || x.from, photo: x.photo || null, text: x.text || '', image: x.image || null, ts: x.ts, seen: !!(me && (x.seenBy || []).includes(me)), seenCount: (x.seenBy || []).length }; }
/* ---------------- friends (username-only DMs) ---------------- */
DB.friendships = Array.isArray(DB.friendships) ? DB.friendships : [];
DB.friendRequests = Array.isArray(DB.friendRequests) ? DB.friendRequests : [];
DB.blockedBy = DB.blockedBy && typeof DB.blockedBy === 'object' ? DB.blockedBy : {};
const pairKey = (a, b) => [a, b].sort().join(':');
const areFriends = (a, b) => !!a && !!b && a !== b && DB.friendships.some(f => pairKey(f.a, f.b) === pairKey(a, b));
const pendingReq = (from, to) => DB.friendRequests.find(r => r.from === from && r.to === to && r.status === 'pending');
const rejectedReq = (from, to) => DB.friendRequests.some(r => r.from === from && r.to === to && r.status === 'rejected');
function friendState(me, other) {
  if (!me || !other || me === other) return 'self';
  if (isBlockedBy(me, other) || isBlockedBy(other, me)) return 'blocked';
  if (areFriends(me, other)) return 'friends';
  if (pendingReq(me, other)) return 'pending_sent';
  if (pendingReq(other, me)) return 'pending_received';
  if (rejectedReq(me, other) || rejectedReq(other, me)) return 'rejected';
  return 'none';
}
const userExists = n => !!DB.users[n] || known.has(n) || online(n);
function profileOf(name, me) {
  const u = DB.users[name];
  const myFriends = new Set(DB.friendships.filter(f => f.a === me || f.b === me).map(f => f.a === me ? f.b : f.a));
  const theirFriends = DB.friendships.filter(f => f.a === name || f.b === name).map(f => f.a === name ? f.b : f.a);
  return { name, username: name, display: u ? (u.display || name) : name, photo: u ? (u.photo || null) : null, bio: u ? (u.bio || '') : '', online: online(name), state: friendState(me, name), mutual: theirFriends.filter(x => myFriends.has(x)).length };
}
function friendsPayload(me) {
  const friends = DB.friendships.filter(f => f.a === me || f.b === me).map(f => profileOf(f.a === me ? f.b : f.a, me)).sort((a,b)=>(b.online-a.online)||a.name.localeCompare(b.name));
  const incoming = DB.friendRequests.filter(r => r.to === me && r.status === 'pending').map(r => Object.assign(profileOf(r.from, me), { ts: r.ts }));
  const outgoing = DB.friendRequests.filter(r => r.from === me && r.status === 'pending').map(r => Object.assign(profileOf(r.to, me), { ts: r.ts }));
  return { t: 'friends', friends, incoming, outgoing };
}
function sendToUser(user, obj) { const payload = JSON.stringify(obj); for (const c of wss.clients) if (c.user === user && c.readyState === 1) c.send(payload); }
// Deliver missed calls recorded while the user was offline (stored in DB).
function deliverMissed(ws) {
  const mc = (DB.missedCalls && DB.missedCalls[ws.user]) || [];
  if (!mc.length) return;
  delete DB.missedCalls[ws.user]; saveDB();
  ws.send(JSON.stringify({ t: 'missed', calls: mc }));
}
const displayName = n => (DB.users[n] && DB.users[n].display) || n;
/* ---------------- Web Push (free): true push notifications even when the
   tab is fully closed. The browser push service (Google FCM / Mozilla /
   Apple) delivers the push to the device; the service worker shows it.
   Setup (free, once): generate VAPID keys with `npx web-push generate-vapid-keys`
   and set VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY / VAPID_SUBJECT in Render.
   Without the keys, push is simply disabled — missed calls are still
   recorded and shown on next open (the previous fallback). */
let webpushLib = null, pushEnabled = false;
function initPush() {
  if (!E.VAPID_PUBLIC_KEY || !E.VAPID_PRIVATE_KEY) { console.log('Chatly push: VAPID keys not set — closed-tab push disabled (missed calls still recorded). Generate keys: npx web-push generate-vapid-keys'); return; }
  try {
    webpushLib = require('web-push');
    webpushLib.setVapidDetails(E.VAPID_SUBJECT || 'mailto:chatly@example.com', E.VAPID_PUBLIC_KEY, E.VAPID_PRIVATE_KEY);
    pushEnabled = true;
    console.log('Chatly push: Web Push enabled');
  } catch (e) { console.warn('Chatly push: web-push unavailable (' + e.message + ') — closed-tab push disabled'); }
}
async function sendPushToUser(user, payload) {
  if (!pushEnabled || !webpushLib) return false;
  DB.pushSubs = (DB.pushSubs && typeof DB.pushSubs === 'object') ? DB.pushSubs : {};
  const subs = Array.isArray(DB.pushSubs[user]) ? DB.pushSubs[user] : [];
  if (!subs.length) return false;
  const body = JSON.stringify(payload);
  let sent = false, changed = false;
  const keep = [];
  for (const sub of subs) {
    try { await webpushLib.sendNotification(sub, body); sent = true; keep.push(sub); }
    catch (e) {
      if (e && (e.statusCode === 410 || e.statusCode === 404)) { changed = true; /* expired/uninstalled subscription: drop it */ }
      else { keep.push(sub); console.warn('Chatly push failed for ' + user + ': ' + (e && (e.message || e.statusCode))); }
    }
  }
  if (changed) { if (keep.length) DB.pushSubs[user] = keep; else delete DB.pushSubs[user]; saveDB(); }
  return sent;
}
function syncFriends(a, b, event) {
  for (const u of [a, b]) if (u) sendToUser(u, Object.assign(friendsPayload(u), { event: event || 'sync', peer: u === a ? b : a }));
}
/* CORS: same-origin by default. If PUBLIC_URL is set (your own domain),
   cross-origin calls from exactly that origin are allowed. Never '*':
   with '*' any website could call the Chatly API in a visitor's browser. */
const CORS_ORIGIN = (E.PUBLIC_URL || '').replace(/\/$/, '') || null;
function corsHeaders() { return CORS_ORIGIN ? { 'access-control-allow-origin': CORS_ORIGIN, 'vary': 'Origin' } : {}; }
function sendJSON(r, code, obj) { const b = JSON.stringify(obj); r.writeHead(code, Object.assign({ 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-cache' }, corsHeaders())); r.end(b); }
function readBody(q, max = 65536) {
  return new Promise((res, rej) => {
    let b = ''; q.on('data', c => { b += c; if (b.length > max) { q.destroy(); rej(new Error('too large')); } });
    q.on('end', () => { try { res(b ? JSON.parse(b) : {}); } catch (e) { rej(new Error('bad json')); } });
    q.on('error', rej);
  });
}
/* ---------------- simple in-memory rate limiting (free, no deps) ---------------- */
const rlStore = new Map(); // key -> { n, reset }
function rateLimit(key, max, windowMs) {
  const now = Date.now(); let e = rlStore.get(key);
  if (!e || now > e.reset) { e = { n: 0, reset: now + windowMs }; rlStore.set(key, e); }
  e.n += 1;
  return e.n <= max;
}
setInterval(() => { const now = Date.now(); for (const [k, e] of rlStore) if (now > e.reset) rlStore.delete(k); }, 60000);
const clientIp = q => (q.socket && q.socket.remoteAddress) || 'unknown';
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
  if (!u) { u = { name, display: info.name || name, photo: info.picture || null, email, googleEmail: email, usernameChosen: false, created: Date.now() }; DB.users[name] = u; }
  else {
    const wasPasswordAccount = !!u.passHash;
    u.googleEmail = email; u.email = email; if (info.picture && !u.photo) u.photo = info.picture; if (info.name && !u.display) u.display = info.name;
    // A pre-existing password account already chose its username at signup.
    // A Google-created account from before this feature has only an auto-generated
    // name, so it is asked to choose once (usernameChosen stays falsy).
    if (wasPasswordAccount) u.usernameChosen = true;
  }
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
  if (q.method === 'OPTIONS' && u.pathname.startsWith('/api/')) { r.writeHead(204, Object.assign({ 'access-control-allow-methods': 'GET,POST,OPTIONS', 'access-control-allow-headers': 'content-type,authorization' }, corsHeaders())); return r.end(); }
  try {
    // --- Public privacy policy (required for publishing Google sign-in) ---
    if (u.pathname === '/privacy' && q.method === 'GET') {
      r.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache' });
      return r.end(`<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>سياسة الخصوصية — Chatly | Privacy Policy</title>
<meta name="description" content="Chatly privacy policy / سياسة خصوصية شاتلي">
<style>
  *{box-sizing:border-box}
  body{margin:0;background:#0b0d17;color:#eef1ff;font-family:system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans Arabic",Arial,sans-serif;line-height:1.75}
  .wrap{max-width:820px;margin:0 auto;padding:28px 18px 56px}
  .brand{display:flex;align-items:center;gap:12px;margin-bottom:8px}
  .logo{width:46px;height:46px;border-radius:14px;background:linear-gradient(135deg,#2f5bff,#27c4ee);display:grid;place-items:center;font-size:24px}
  h1{font-size:30px;margin:10px 0 4px;letter-spacing:-.02em}
  h1 b{background:linear-gradient(90deg,#5b8cff,#27c4ee);-webkit-background-clip:text;background-clip:text;color:transparent}
  h2{font-size:19px;margin:28px 0 6px;color:#9fd8ff}
  p,li{color:#c9d2f2;font-size:16px}
  ul{padding-inline-start:22px;margin:6px 0}
  .date{color:#8b96bd;font-size:14px;margin:0 0 18px}
  .card{background:#12162b;border:1px solid #232a4d;border-radius:20px;padding:22px 22px 8px;margin-top:18px}
  a{color:#5ee1ff}
  .en{direction:ltr;text-align:left}
  .back{display:inline-block;margin-top:26px;color:#5ee1ff;text-decoration:none;font-weight:600}
  hr{border:0;border-top:1px solid #232a4d;margin:34px 0}
</style>
</head>
<body>
<main class="wrap">
  <div class="brand"><div class="logo">💬</div><strong>Chatly</strong></div>
  <h1>سياسة الخصوصية — <b>Chatly</b></h1>
  <p class="date">تاريخ السياسة: 6 ديسمبر 2026 · الموقع: https://chatly-server-wmkz.onrender.com</p>

  <section class="card">
    <h2>إحنا بنجمع إيه؟</h2>
    <ul>
      <li><strong>بيانات الحساب:</strong> اسم المستخدم، الاسم الظاهر، وصورة البروفايل والوصف اللي بتختار تضيفهم.</li>
      <li><strong>تسجيل الدخول بجوجل:</strong> لو دخلت بجوجل، بنستلم من جوجل بريدك الإلكتروني واسمك وصورة بروفايلك، ضمن الصلاحيات <span dir="ltr">openid</span> و<span dir="ltr">email</span> و<span dir="ltr">profile</span> بس، عشان نعمل حسابك ونسجّل دخولك. مش بنطلب الوصول لبريدك أو ملفاتك أو أي بيانات تانية من حساب جوجل.</li>
      <li><strong>المحتوى اللي بتبعته:</strong> الرسائل والصور والملفات والاستيكرات والرسائل الصوتية والستوريز وطلبات الصداقة، والموقع الجغرافي بس لو اخترت تبعته بنفسك.</li>
      <li><strong>بيانات تقنية:</strong> بيانات لازمة لتشغيل الخدمة، زي حالة الاتصال والجلسات وإعدادات التطبيق.</li>
    </ul>

    <h2>بنستخدم البيانات دي في إيه؟</h2>
    <p>عشان نشغّل شاتلي: تسجيل الدخول، توصيل الرسائل والمكالمات، عرض البروفايل والأصدقاء والستوريز، وحماية الحسابات من إساءة الاستخدام. إحنا <strong>مش بنبيع بياناتك الشخصية</strong>.</p>

    <h2>البيانات بتتخزن فين؟</h2>
    <p>بيانات الحساب والمحتوى اللازم لتشغيل الخدمة بتتخزن على سيرفر شاتلي المستضاف على Render. وكمان التطبيق بيستخدم التخزين المحلي في متصفحك (<span dir="ltr">local storage</span> و<span dir="ltr">IndexedDB</span>) لحفظ تسجيل الدخول والتفضيلات وبعض المحادثات والوسائط على جهازك، وملفات تعريف ارتباط أو تخزين مشابه لو احتاجها تسجيل الدخول.</p>

    <h2>تحكمك في بياناتك</h2>
    <p>تقدر تحذف محادثاتك من التطبيق، وتحظر أي مستخدم، وتبلّغ عن أي محتوى أو حساب. ولو عايز تسأل عن خصوصيتك أو تطلب حذف حسابك وبياناتك، ابعتلنا على <a href="mailto:ahmedpoints111asa@gmail.com">ahmedpoints111asa@gmail.com</a>.</p>

    <h2>تحديثات السياسة</h2>
    <p>لو غيّرنا السياسة دي هنحدّث الصفحة دي ونغيّر تاريخها اللي فوق.</p>
  </section>

  <hr>

  <section class="card en" lang="en">
    <h1>Privacy Policy — <b>Chatly</b></h1>
    <p class="date">Policy date: 6 December 2026 · Website: https://chatly-server-wmkz.onrender.com</p>

    <h2>What we collect</h2>
    <ul>
      <li><strong>Account information:</strong> your username, display name, and any profile photo or bio you choose to add.</li>
      <li><strong>Google sign-in:</strong> if you sign in with Google, we receive your email address, name, and profile photo from Google under the <em>openid</em>, <em>email</em>, and <em>profile</em> scopes only, to create your account and sign you in. We do not request access to your Gmail, Drive files, or other Google account data.</li>
      <li><strong>Content you send:</strong> messages, photos, files, stickers, voice messages, stories, and friend requests — and your location only if you choose to send it.</li>
      <li><strong>Technical data:</strong> data needed to run the service, such as connection status, sessions, and app settings.</li>
    </ul>

    <h2>How we use it</h2>
    <p>To operate Chatly: signing you in, delivering messages and calls, showing profiles, friends and stories, and protecting accounts from abuse. We <strong>do not sell your personal data</strong>.</p>

    <h2>Where data is stored</h2>
    <p>Account data and content needed to run the service are stored on the Chatly server hosted on Render. The app also uses local storage and IndexedDB in your browser to keep sign-in state, preferences, and some chats and media on your device, and cookies or similar storage where sign-in requires it.</p>

    <h2>Your control</h2>
    <p>You can delete your chats in the app, block any user, and report content or accounts. For privacy questions or to request deletion of your account and data, contact <a href="mailto:ahmedpoints111asa@gmail.com">ahmedpoints111asa@gmail.com</a>.</p>

    <h2>Policy updates</h2>
    <p>If we change this policy, we will update this page and the date above.</p>
  </section>

  <a class="back" href="/">← الرجوع لشاتلي · Back to Chatly</a>
</main>
</body>
</html>`);
    }
    // --- PWA: manifest, service worker and icon (served here so deploy stays 2 files) ---
    if (u.pathname === '/manifest.webmanifest') {
      const manifest = { name: 'Chatly', short_name: 'Chatly', description: 'Chat with anyone, on any device.', start_url: '/', scope: '/', display: 'standalone', background_color: '#0b0d17', theme_color: '#0b0d17', icons: [{ src: '/icon.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'any maskable' }] };
      r.writeHead(200, { 'content-type': 'application/manifest+json; charset=utf-8', 'cache-control': 'no-cache' }); return r.end(JSON.stringify(manifest));
    }
    if (u.pathname === '/icon.svg') {
      r.writeHead(200, { 'content-type': 'image/svg+xml; charset=utf-8', 'cache-control': 'public, max-age=86400' });
      return r.end('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#2f5bff"/><stop offset="1" stop-color="#27c4ee"/></linearGradient></defs><rect width="512" height="512" rx="110" fill="#0b0d17"/><path d="M256 92a150 150 0 1 0 88 266l70 34-20-74A150 150 0 0 0 256 92z" fill="url(#g)"/><circle cx="190" cy="250" r="24" fill="#fff"/><circle cx="256" cy="250" r="24" fill="#fff"/><circle cx="322" cy="250" r="24" fill="#fff"/></svg>');
    }
    if (u.pathname === '/sw.js') {
      r.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'no-cache', 'service-worker-allowed': '/' });
      return r.end([
        "const CACHE='chatly-v3';",
        "self.addEventListener('install',e=>{e.waitUntil(caches.open(CACHE).then(c=>c.addAll(['/','/manifest.webmanifest','/icon.svg'])).then(()=>self.skipWaiting()));});",
        "self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim()));});",
        "self.addEventListener('fetch',e=>{if(e.request.method!=='GET')return;const u=new URL(e.request.url);if(u.pathname.startsWith('/api/'))return;e.respondWith(fetch(e.request).then(r=>{const c=r.clone();caches.open(CACHE).then(x=>x.put(e.request,c));return r;}).catch(()=>caches.match(e.request).then(r=>r||caches.match('/'))));});",
        "self.addEventListener('push',e=>{let d={title:'Chatly',body:'New message'};try{d=Object.assign(d,e.data?e.data.json():{});}catch(_){if(e.data)d.body=e.data.text();}const opts={body:d.body,icon:'/icon.svg',badge:'/icon.svg',tag:d.tag||'chatly',data:{url:d.url||'/',type:d.type||'message',from:d.from||null},requireInteraction:d.type==='call',vibrate:d.type==='call'?[200,100,200,100,200]:undefined};if(Array.isArray(d.actions))opts.actions=d.actions;e.waitUntil(self.registration.showNotification(d.title,opts));});",
        "self.addEventListener('notificationclick',e=>{e.notification.close();const data=e.notification.data||{};if(e.action==='decline')return;const url=data.url||'/';e.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true}).then(cs=>{for(const c of cs){try{c.postMessage({type:'chatly-push-open',push:data},new URL(c.url).origin);}catch(_){}if('focus' in c)return c.focus();}return clients.openWindow(url);}));});"
      ].join('\n'));
    }
    // --- public config ---
    if (u.pathname === '/api/config' && q.method === 'GET') return sendJSON(r, 200, { google: !!googleClientId(), googleClientId: googleClientId(), requireGoogle: E.REQUIRE_GOOGLE === '1', vapidPublicKey: E.VAPID_PUBLIC_KEY || null, push: pushEnabled, features: { stories: true, pwa: true, googleUsernameChoice: true } });
    // --- Google Client ID: env vars ONLY. It must never be settable through an
    // unauthenticated API call — before this fix, any visitor could point
    // sign-in at their own Google project. Set GOOGLE_CLIENT_ID in the
    // Render dashboard (or render.yaml) and redeploy. ---
    if (u.pathname === '/api/config/google' && q.method === 'POST') {
      return sendJSON(r, 400, { error: 'Google Client ID is managed by the GOOGLE_CLIENT_ID environment variable. Set it in the Render dashboard (or render.yaml) and redeploy.' });
    }
    // --- Web Push subscription (free). The VAPID *public* key is public by
    // design — the client needs it to subscribe. Subscriptions are stored
    // in the DB (MongoDB/db.json) like everything else, max 5 devices/user.
    if (u.pathname === '/api/push/vapid-public-key' && q.method === 'GET') return sendJSON(r, 200, { vapidPublicKey: E.VAPID_PUBLIC_KEY || null, enabled: pushEnabled });
    if (u.pathname === '/api/push/subscribe' && q.method === 'POST') {
      const body = await readBody(q); const a = authOf(q, body);
      if (!a) return sendJSON(r, 401, { error: 'Sign in first.' });
      const sub = body.subscription;
      if (!sub || typeof sub.endpoint !== 'string' || !sub.endpoint.startsWith('https://') || !sub.keys || typeof sub.keys.p256dh !== 'string' || typeof sub.keys.auth !== 'string') return sendJSON(r, 400, { error: 'Invalid push subscription.' });
      DB.pushSubs = DB.pushSubs || {};
      const list = Array.isArray(DB.pushSubs[a.user.name]) ? DB.pushSubs[a.user.name] : [];
      const clean = { endpoint: sub.endpoint.slice(0, 500), keys: { p256dh: String(sub.keys.p256dh).slice(0, 200), auth: String(sub.keys.auth).slice(0, 200) }, updated: Date.now() };
      const idx = list.findIndex(x => x.endpoint === clean.endpoint);
      if (idx >= 0) list[idx] = clean; else list.push(clean);
      DB.pushSubs[a.user.name] = list.slice(-5);
      saveDBNow();
      return sendJSON(r, 200, { ok: true, push: pushEnabled });
    }
    if (u.pathname === '/api/push/unsubscribe' && q.method === 'POST') {
      const body = await readBody(q); const a = authOf(q, body);
      if (!a) return sendJSON(r, 401, { error: 'Sign in first.' });
      DB.pushSubs = DB.pushSubs || {};
      if (body.endpoint) DB.pushSubs[a.user.name] = (DB.pushSubs[a.user.name] || []).filter(x => x.endpoint !== body.endpoint);
      else delete DB.pushSubs[a.user.name];
      saveDB();
      return sendJSON(r, 200, { ok: true });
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
      if (!rateLimit('signup:' + clientIp(q), 5, 60 * 60 * 1000)) return sendJSON(r, 429, { error: 'Too many accounts created from this device. Try again later.' });
      const name = cleanName(body.name);
      const pw = String(body.password || '');
      if (name.length < 2) return sendJSON(r, 400, { error: 'Pick a name with at least 2 characters (letters, numbers, . _ -).' });
      if (pw.length < 6) return sendJSON(r, 400, { error: 'Password must be at least 6 characters.' });
      if (DB.users[name]) return sendJSON(r, 400, { error: 'That name is taken. Try another one.' });
      const salt = crypto.randomBytes(16).toString('hex');
      DB.users[name] = { name, display: String(body.display || name).slice(0, 40), photo: null, bio: '', email: null, usernameChosen: true, passHash: hashPass(pw, salt), salt, created: Date.now() };
      saveDBNow();
      const { token, session } = newSession(name, q.headers['user-agent']);
      return sendJSON(r, 200, { ok: true, token, sessionId: session.id, user: publicUser(DB.users[name]) });
    }
    if (u.pathname === '/api/auth/login' && q.method === 'POST') {
      const body = await readBody(q);
      if (!rateLimit('login:' + clientIp(q), 5, 60 * 1000)) return sendJSON(r, 429, { error: 'Too many login attempts. Wait a minute and try again.' });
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
    // --- current account, Google username choice, profile, export ---
    if (u.pathname === '/api/me' && q.method === 'GET') {
      const a = authOf(q, { token: u.searchParams.get('token') });
      if (!a) return sendJSON(r, 401, { error: 'Sign in first.' });
      return sendJSON(r, 200, { ok: true, user: publicUser(a.user) });
    }
    if (u.pathname === '/api/username-available' && q.method === 'GET') {
      const a = authOf(q, { token: u.searchParams.get('token') });
      const name = cleanName(u.searchParams.get('name'));
      const err = usernameError(name, a ? a.user.name : null);
      return sendJSON(r, 200, { ok: !err, available: !err, name, error: err });
    }
    if (u.pathname === '/api/auth/choose-username' && q.method === 'POST') {
      const body = await readBody(q); const a = authOf(q, body);
      if (!a) return sendJSON(r, 401, { error: 'Sign in first.' });
      if (!a.user.googleEmail) return sendJSON(r, 400, { error: 'Username choice is for Google accounts.' });
      if (a.user.usernameChosen) return sendJSON(r, 400, { error: 'You already chose your username.' });
      const name = cleanName(body.username);
      const err = usernameError(name, a.user.name);
      if (err) return sendJSON(r, 400, { error: err });
      const old = a.user.name;
      if (name !== old) {
        delete DB.users[old]; a.user.name = name; DB.users[name] = a.user;
        for (const s of DB.sessions) if (s.user === old) s.user = name;
        for (const ch of DB.channels) { if (ch.admin === old) ch.admin = name; ch.subs = (ch.subs || []).map(x => x === old ? name : x); }
        for (const list of Object.values(DB.channelMsgs || {})) for (const m of list) if (m.from === old) m.from = name;
        for (const st of pruneStories()) if (st.from === old) st.from = name;
        for (const rep2 of (DB.reports || [])) { if (rep2.from === old) rep2.from = name; if (rep2.user === old) rep2.user = name; }
        for (const f of DB.friendships) { if (f.a === old) f.a = name; if (f.b === old) f.b = name; }
        for (const r2 of DB.friendRequests) { if (r2.from === old) r2.from = name; if (r2.to === old) r2.to = name; }
        // Pending room/chat invites waiting for delivery (memory): rename from/to/room and the key.
        for (const [u, list] of pending) { for (const iv of list) { if (iv.from === old) iv.from = name; if (iv.to === old) iv.to = name; if (iv.room) iv.room = iv.room.split(':').map(p => p === old ? name : p).join(':'); } if (u === old) { pending.set(name, list); pending.delete(old); } }
        // Offline DM queue: keys are recipient names; entries carry from + room.
        for (const [u, list] of queue) { for (const mm of list) { if (mm.from === old) mm.from = name; if (mm.room) mm.room = mm.room.split(':').map(p => p === old ? name : p).join(':'); } if (u === old) { queue.set(name, list); queue.delete(old); } }
        // Persisted guest name claim + stored missed calls.
        if (DB.guestClaims && DB.guestClaims[old]) { DB.guestClaims[name] = DB.guestClaims[old]; delete DB.guestClaims[old]; claims.set(name, claims.get(old)); claims.delete(old); }
        if (DB.missedCalls && DB.missedCalls[old]) { const mc = DB.missedCalls[old]; for (const x of mc) { if (x.from === old) x.from = name; if (x.room) x.room = x.room.split(':').map(p => p === old ? name : p).join(':'); } DB.missedCalls[name] = mc; delete DB.missedCalls[old]; }
        if (DB.pushSubs && DB.pushSubs[old]) { DB.pushSubs[name] = DB.pushSubs[old]; delete DB.pushSubs[old]; }
        if (DB.blockedBy[old]) { DB.blockedBy[name] = DB.blockedBy[old]; delete DB.blockedBy[old]; }
        for (const k of Object.keys(DB.blockedBy)) DB.blockedBy[k] = DB.blockedBy[k].map(x => x === old ? name : x);
        known.delete(old); known.add(name);
      }
      a.user.usernameChosen = true; saveDBNow();
      return sendJSON(r, 200, { ok: true, user: publicUser(a.user) });
    }
    if (u.pathname === '/api/profile' && q.method === 'POST') {
      const body = await readBody(q, 400000); const a = authOf(q, body);
      if (!a) return sendJSON(r, 401, { error: 'Sign in first.' });
      if (body.display !== undefined) a.user.display = String(body.display || a.user.name).slice(0, 40) || a.user.name;
      if (body.bio !== undefined) a.user.bio = String(body.bio || '').slice(0, 160);
      if (body.photo !== undefined) {
        const ph = body.photo ? String(body.photo) : null;
        if (ph && (!/^data:image\/(png|jpeg|webp);base64,/.test(ph) || ph.length > 300000)) return sendJSON(r, 400, { error: 'Profile photo is too large.' });
        a.user.photo = ph;
      }
      saveDBNow();
      return sendJSON(r, 200, { ok: true, user: publicUser(a.user) });
    }
    if (u.pathname === '/api/account/export' && q.method === 'GET') {
      const a = authOf(q, { token: u.searchParams.get('token') });
      if (!a) return sendJSON(r, 401, { error: 'Sign in first.' });
      const me = a.user.name;
      return sendJSON(r, 200, { ok: true, exportedAt: new Date().toISOString(), user: publicUser(a.user),
        sessions: DB.sessions.filter(x => x.user === me).map(x => ({ created: x.created, lastSeen: x.lastSeen, ua: x.ua })),
        channels: DB.channels.filter(c => c.admin === me || (c.subs || []).includes(me)).map(c => channelPublic(c, me)),
        stories: pruneStories().filter(x => x.from === me).map(x => publicStory(x, me)), friends: friendsPayload(me).friends.map(f => f.name) });
    }
    if (u.pathname === '/api/stories' && q.method === 'GET') {
      const a = authOf(q, { token: u.searchParams.get('token') });
      const me = a ? a.user.name : cleanName(u.searchParams.get('name'));
      return sendJSON(r, 200, { ok: true, stories: pruneStories().slice(-100).map(x => publicStory(x, me)) });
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
        const gu = linkGoogleUser(info);
        const name = gu.name;
        // Real expiring session token (validated by findSession on hello).
        // The old sign(name) token was forgeable by anyone (public default secret).
        const { token } = newSession(name, q.headers['user-agent']);
        const dest = 'chatly://auth?' + new URLSearchParams({ name, display: gu.display || name, token, needsUsername: gu.usernameChosen ? '0' : '1' });
        r.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        return r.end('<meta name=viewport content="width=device-width"><body style="font-family:sans-serif;text-align:center;padding:40px;background:#0b141a;color:#fff"><h2>Signed in ✅</h2><p>Opening Chatly…</p><a style="color:#25d366" href="' + dest + '">Tap here if the app does not open</a><script>location.href=' + JSON.stringify(dest) + '</script>');
      } catch (e) { r.writeHead(500); return r.end('Sign-in failed'); }
    }
    if (u.pathname === '/' || u.pathname === '/index.html') { try { const f = fs.readFileSync(path.join(__dirname, 'index.html')); r.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache' }); return r.end(f); } catch (e) { } }
    r.writeHead(200); r.end('Chatly server OK');
  } catch (e) { try { sendJSON(r, 500, { error: 'Server error: ' + e.message }); } catch (e2) { } }
});
const wss = new WebSocketServer({ server, maxPayload: 3 * 1024 * 1024 });
const claims = new Map(Object.entries(DB.guestClaims || {})); // guest name -> key hash (persisted in DB, survives restarts)
const queue = new Map(); // user -> [msg] for offline DM recipients (memory only)
const online = u => { for (const c of wss.clients) if (c.user === u && c.readyState === 1) return true; return false; };
const presence = (ws, on) => { for (const [room, set] of rooms) if (set.has(ws)) for (const c of set) if (c !== ws && c.readyState === 1) c.send(JSON.stringify({ t: 'pres', room, user: ws.user, on })); };
const rooms = new Map();
const known = new Set(); // every name that ever connected since the server started
const pending = new Map(); // user -> invites waiting for them (memory only)
const blocks = new Map(Object.entries(DB.blockedBy || {}).map(([k, v]) => [k, new Set(Array.isArray(v) ? v : [])])); // persisted in DB, clients also re-sync on connect
const isBlockedBy = (blocker, name) => !!(blocks.get(blocker) && blocks.get(blocker).has(name));
function peopleListFor(me) {
  const out = new Map();
  for (const u of Object.values(DB.users)) if (!u.googleEmail || u.usernameChosen) out.set(u.name, { name: u.name, display: u.display || u.name, photo: u.photo || null, bio: u.bio || '', online: online(u.name) });
  for (const n of known) if (!out.has(n)) out.set(n, { name: n, display: n, online: online(n) });
  return [...out.values()].filter(p => p.name !== me).map(p => Object.assign(p, { username: p.name, state: friendState(me, p.name), mutual: profileOf(p.name, me).mutual })).sort((a, b) => (b.online - a.online) || a.name.localeCompare(b.name)).slice(0, 100);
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
/* ICE servers.
   Free public STUN servers only discover your public address (no media
   relay, no credentials needed) — Google + Cloudflare + stunprotocol.org.
   Media relay needs TURN:
   - Default (free, shared): OpenRelay (metered.ca) — a free public TURN
     project, best effort: shared with everyone, can be slow or blocked.
   - Your own TURN (free): run coturn on an Oracle Cloud Always Free VM —
     see coturn/README.md. Then set TURN_URL/TURN_USER/TURN_PASS and it is
     used instead of OpenRelay. */
const ice = () => { const l = [{ urls: [
  'stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302',
  'stun:stun2.l.google.com:19302', 'stun:stun3.l.google.com:19302',
  'stun:stun4.l.google.com:19302',
  'stun:stun.cloudflare.com:3478',
  'stun:stun.stunprotocol.org:3478'
]}];
  if (E.TURN_URL) l.push({ urls: [E.TURN_URL], username: E.TURN_USER, credential: E.TURN_PASS });
  else l.push({ urls: ['turn:openrelay.metered.ca:80', 'turn:openrelay.metered.ca:443', 'turn:openrelay.metered.ca:443?transport=tcp', 'turns:openrelay.metered.ca:443'], username: 'openrelayproject', credential: 'openrelayproject' }); // public shared relay, best effort
  return l; };
wss.on('connection', ws => {
  ws.alive = true; ws.on('pong', () => ws.alive = true);
  ws.on('message', raw => {
    let m; try { m = JSON.parse(raw.toString()); } catch { return; }
    if (m.t === 'hello') {
      const user = String(m.user || '').slice(0, 30).toLowerCase();
      // Session token (account / Google sign-in) takes precedence.
      // NOTE: the old legacy token sign(name) was removed — it let anyone
      // impersonate any user. Only real expiring sessions are accepted now.
      if (m.token) { const s = findSession(m.token); if (s && DB.users[s.user]) { ws.user = s.user; ws.sessionId = s.id; ws.verified = true; known.add(ws.user); ws.send(JSON.stringify({ t: 'cfg', ice: ice(), google: !!googleClientId(), googleClientId: googleClientId(), verified: true })); ws.send(JSON.stringify(friendsPayload(ws.user))); deliverMissed(ws); return; } /* invalid token: fall through to guest mode */ }
      if (E.REQUIRE_GOOGLE === '1') { ws.send(JSON.stringify({ t: 'authfail' })); return ws.close(); }
      if (!user) return ws.close();
      if (m.key) {
        // Guest name claim, persisted in the DB (db.json or MongoDB) so a
        // restart cannot let someone else steal this guest's name.
        const h = sha(m.key); DB.guestClaims = DB.guestClaims || {};
        if (DB.guestClaims[user] && DB.guestClaims[user] !== h) { ws.send(JSON.stringify({ t: 'nametaken' })); return ws.close(); }
        if (!DB.guestClaims[user]) { DB.guestClaims[user] = h; claims.set(user, h); saveDB(); }
      }
      ws.user = user; ws.verified = false; known.add(user);
      for (const iv of (pending.get(user) || [])) ws.send(JSON.stringify(iv)); pending.delete(user);
      ws.send(JSON.stringify({ t: 'cfg', ice: ice(), google: !!googleClientId(), googleClientId: googleClientId(), verified: ws.verified })); ws.send(JSON.stringify(friendsPayload(ws.user))); deliverMissed(ws); return;
    }
    if (!ws.user) return;
    if (m.t === 'exists') { const n = String(m.name || '').toLowerCase().slice(0, 30); ws.send(JSON.stringify({ t: 'exists', name: n, ok: known.has(n) || online(n) || !!DB.users[n] })); return; }
    if (m.t === 'people') { ws.send(JSON.stringify({ t: 'people', people: peopleListFor(ws.user) })); return; }
    if (m.t === 'search') {
      const q = cleanName(m.q);
      const lev = (a, b) => { const d = Array.from({length: b.length + 1}, (_, i) => i); for (let i = 1; i <= a.length; i++) { let prev = d[0]; d[0] = i; for (let j = 1; j <= b.length; j++) { const t = d[j]; d[j] = Math.min(d[j] + 1, d[j-1] + 1, prev + (a[i-1] === b[j-1] ? 0 : 1)); prev = t; } } return d[b.length]; };
      const score = name => {
        if (!q) return 1;
        if (name === q) return 100;
        if (name.startsWith(q)) return 90 - Math.min(20, name.length - q.length);
        const idx = name.indexOf(q); if (idx >= 0) return 75 - idx;
        // subsequence
        let i = 0; for (const ch of name) if (ch === q[i]) i++;
        if (i === q.length) return 55;
        const d = lev(q, name); if (d <= Math.max(1, Math.floor(q.length / 3))) return 60 - d * 8;
        const d2 = lev(q, name.slice(0, q.length)); if (d2 <= (q.length >= 4 ? 2 : 1)) return 50 - d2 * 4;
        return 0;
      };
      const names = new Set([...Object.keys(DB.users), ...known]);
      const results = [...names].filter(n => n !== ws.user).map(n => [score(n), n]).filter(x => x[0] > 0)
        .sort((a, b) => b[0] - a[0] || a[1].localeCompare(b[1])).slice(0, 20)
        .map(x => Object.assign(profileOf(x[1], ws.user), { score: x[0] }));
      ws.send(JSON.stringify({ t: 'search', q, results })); return;
    }
    if (m.t === 'lookup') {
      const n = cleanName(m.name);
      if (!n) { ws.send(JSON.stringify({ t: 'lookup', name: n, ok: false, error: 'empty' })); return; }
      if (n === ws.user) { ws.send(JSON.stringify({ t: 'lookup', name: n, ok: false, error: 'self', profile: profileOf(n, ws.user) })); return; }
      if (!userExists(n)) { ws.send(JSON.stringify({ t: 'lookup', name: n, ok: false, error: 'not_found' })); return; }
      ws.send(JSON.stringify({ t: 'lookup', name: n, ok: true, profile: profileOf(n, ws.user) })); return;
    }
    if (m.t === 'friends') { ws.send(JSON.stringify(friendsPayload(ws.user))); return; }
    if (m.t === 'friend-request') {
      const to = cleanName(m.to);
      const fail = error => ws.send(JSON.stringify({ t: 'friend-error', error, peer: to, state: to ? friendState(ws.user, to) : 'none' }));
      if (!rateLimit('fr:' + ws.user, 10, 60 * 1000)) return fail('rate_limited');
      if (!to || to === ws.user) return fail('self');
      if (RESERVED_NAMES.has(to) || to === 'bot') return fail('reserved');
      if (!userExists(to)) return fail('not_found');
      if (isBlockedBy(ws.user, to) || isBlockedBy(to, ws.user)) return fail('blocked');
      if (areFriends(ws.user, to)) return fail('already_friends');
      if (pendingReq(ws.user, to)) return fail('already_pending');
      if (pendingReq(to, ws.user)) return fail('pending_received');
      DB.friendRequests = DB.friendRequests.filter(r => !(r.from === ws.user && r.to === to && r.status === 'rejected'));
      DB.friendRequests.push({ id: rid(), from: ws.user, to, ts: Date.now(), status: 'pending' }); saveDBNow();
      syncFriends(ws.user, to, 'request'); return;
    }
    if (m.t === 'friend-accept') {
      const from = cleanName(m.from); const r = pendingReq(from, ws.user);
      if (!r) { ws.send(JSON.stringify({ t: 'friend-error', error: 'no_request', peer: from })); return; }
      if (isBlockedBy(ws.user, from) || isBlockedBy(from, ws.user)) { ws.send(JSON.stringify({ t: 'friend-error', error: 'blocked', peer: from })); return; }
      DB.friendRequests = DB.friendRequests.filter(x => x !== r && !(x.from === ws.user && x.to === from && x.status === 'pending'));
      if (!areFriends(ws.user, from)) DB.friendships.push({ a: ws.user, b: from, ts: Date.now() });
      saveDBNow(); syncFriends(ws.user, from, 'accepted'); return;
    }
    if (m.t === 'friend-reject') {
      const from = cleanName(m.from); const r = pendingReq(from, ws.user);
      if (r) { r.status = 'rejected'; r.ts = Date.now(); saveDBNow(); }
      syncFriends(ws.user, from, 'rejected'); return;
    }
    if (m.t === 'friend-cancel') {
      const to = cleanName(m.to);
      DB.friendRequests = DB.friendRequests.filter(r => !(r.from === ws.user && r.to === to && r.status === 'pending'));
      saveDBNow(); syncFriends(ws.user, to, 'cancelled'); return;
    }
    if (m.t === 'friend-remove') {
      const other = cleanName(m.user);
      DB.friendships = DB.friendships.filter(f => pairKey(f.a, f.b) !== pairKey(ws.user, other));
      saveDBNow(); syncFriends(ws.user, other, 'removed'); return;
    }
    if (m.t === 'block') {
      const target = String(m.user || '').toLowerCase().slice(0, 30);
      if (target && target !== ws.user) {
        if (!blocks.has(ws.user)) blocks.set(ws.user, new Set());
        if (m.on) { blocks.get(ws.user).add(target);
          DB.friendships = DB.friendships.filter(f => pairKey(f.a, f.b) !== pairKey(ws.user, target));
          DB.friendRequests = DB.friendRequests.filter(r => !((r.from === ws.user && r.to === target) || (r.from === target && r.to === ws.user)));
        } else blocks.get(ws.user).delete(target);
        DB.blockedBy[ws.user] = [...blocks.get(ws.user)]; saveDBNow(); syncFriends(ws.user, target, m.on ? 'blocked' : 'unblocked');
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
    if (m.t === 'stories') { ws.send(JSON.stringify({ t: 'stories', stories: pruneStories().slice(-100).map(x => publicStory(x, ws.user)) })); return; }
    if (m.t === 'story-post') {
      const text = String(m.text || '').slice(0, 280);
      const image = m.image ? String(m.image) : null;
      if (!text.trim() && !image) { ws.send(JSON.stringify({ t: 'story-error', error: 'Write something or add a photo.' })); return; }
      if (image && (!/^data:image\/(png|jpeg|webp);base64,/.test(image) || image.length > 900000)) { ws.send(JSON.stringify({ t: 'story-error', error: 'Story photo is too large.' })); return; }
      const author = DB.users[ws.user];
      if (author && author.googleEmail && !author.usernameChosen) { ws.send(JSON.stringify({ t: 'story-error', error: 'Choose your username first.' })); return; }
      const story = { id: rid(), from: ws.user, display: author ? (author.display || ws.user) : ws.user, photo: author ? (author.photo || null) : null, text, image, ts: Date.now(), seenBy: [ws.user] };
      DB.stories = pruneStories(); DB.stories.push(story); if (DB.stories.length > 300) DB.stories = DB.stories.slice(-300); saveDB();
      const payload = JSON.stringify({ t: 'story', story: publicStory(story, null) });
      for (const c of wss.clients) if (c.readyState === 1 && c.user) c.send(payload);
      ws.send(JSON.stringify({ t: 'story-ok', story: publicStory(story, ws.user) }));
      return;
    }
    if (m.t === 'story-seen') {
      const story = pruneStories().find(x => x.id === String(m.id || ''));
      if (story) { story.seenBy = story.seenBy || []; if (!story.seenBy.includes(ws.user)) { story.seenBy.push(ws.user); saveDB(); } }
      return;
    }
    if (m.t === 'invite') {
      const to = String(m.to || '').toLowerCase().slice(0, 30), room = String(m.room || '').slice(0, 60);
      if (!to || !(room.startsWith('room:') || room.startsWith('ch:') || (room.startsWith('dm:') && room.split(':').includes(ws.user) && room.split(':').includes(to)))) return;
      if (room.startsWith('dm:') && !areFriends(ws.user, to)) { ws.send(JSON.stringify({ t: 'friend-required', room, peer: to, state: friendState(ws.user, to) })); return; }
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
      if (room.startsWith('dm:')) {
        // Private DMs: only the two participants, and only if they are
        // friends. Without this, anyone could join any dm:alice:bob room
        // and silently read messages and listen to calls.
        const parts = room.split(':').slice(1);
        const other = parts.find(n => n !== ws.user);
        if (!parts.includes(ws.user) || !other || !areFriends(ws.user, other)) { ws.send(JSON.stringify({ t: 'join-denied', room })); return; }
      }
      if (!rooms.has(room)) rooms.set(room, new Set()); rooms.get(room).add(ws);
      const q = queue.get(ws.user); if (q) { const keep = []; for (const x of q) { if (x.room === room) ws.send(JSON.stringify(x)); else keep.push(x); } keep.length ? queue.set(ws.user, keep) : queue.delete(ws.user); }
      for (const c of rooms.get(room)) if (c !== ws && c.readyState === 1) { ws.send(JSON.stringify({ t: 'pres', room, user: c.user, on: true })); c.send(JSON.stringify({ t: 'pres', room, user: ws.user, on: true })); }
      broadcastMembers(room);
      return; }
    const room = String(m.room || '').slice(0, 60); const set = rooms.get(room);
    if (!set || !set.has(ws)) return;
    if (m.t === 'msg' && !rateLimit('msg:' + ws.user, 30, 60 * 1000)) { ws.send(JSON.stringify({ t: 'rate', what: 'msg' })); return; }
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
      if (room.startsWith('dm:')) { const other = room.split(':').slice(1).find(n => n !== ws.user);
        if (other && isBlockedBy(other, ws.user)) { ws.send(JSON.stringify({ t: 'not-delivered', room, id: m.id })); return; }
        if (other && !areFriends(ws.user, other)) { ws.send(JSON.stringify({ t: 'friend-required', room, peer: other, id: m.id, state: friendState(ws.user, other) })); return; } }
      for (const c of set) if (c !== ws && c.readyState === 1) c.send(JSON.stringify(m));
      if (room.startsWith('dm:')) { const other = room.split(':').slice(1).find(n => n !== ws.user); if (other && !online(other)) { const l = queue.get(other) || []; if (l.length < 200) l.push(m); queue.set(other, l);
        // True push for the new message even with the tab fully closed.
        sendPushToUser(other, { title: displayName(ws.user), body: String(m.text || '').slice(0, 120) || '📷 صورة', tag: 'msg:' + room, type: 'message', from: ws.user, room, url: '/?chat=' + encodeURIComponent(ws.user) }); } }
      ws.send(JSON.stringify({ t: 'sent', room, id: m.id }));
    } else if (['typing', 'react', 'dlv', 'del', 'sig', 'read', 'edit'].includes(m.t)) {
      if (room.startsWith('dm:') && ['typing', 'react', 'edit', 'sig'].includes(m.t)) { const other = room.split(':').slice(1).find(n => n !== ws.user); if (other && !areFriends(ws.user, other)) { if (m.t === 'sig') ws.send(JSON.stringify({ t: 'friend-required', room, peer: other, state: friendState(ws.user, other) })); return; } }
      if (room.startsWith('ch:') && ['typing', 'react'].includes(m.t)) { /* subscribers may react/typing in channels */ }
      if (m.t === 'sig' && m.kind === 'ring' && room.startsWith('dm:')) {
        // Missed call: the callee is offline, so record it and deliver it
        // as a "missed call" entry when they next connect.
        const other = room.split(':').slice(1).find(n => n !== ws.user);
        if (other && !online(other)) { DB.missedCalls = DB.missedCalls || {}; const arr = DB.missedCalls[other] || []; arr.push({ from: ws.user, room, video: !!m.video, ts: Date.now() }); if (arr.length > 50) arr.splice(0, arr.length - 50); DB.missedCalls[other] = arr; saveDB();
          // True push even with the tab fully closed (Web Push). The service
          // worker shows it with Accept/Decline; Accept opens the chat.
          sendPushToUser(other, { title: 'Chatly', body: (m.video ? '📹 مكالمة فيديو واردة من ' : '📞 مكالمة صوتية واردة من ') + displayName(ws.user), tag: 'call:' + room, type: 'call', from: ws.user, room, video: !!m.video, url: '/?chat=' + encodeURIComponent(ws.user), actions: [{ action: 'accept', title: 'رد' }, { action: 'decline', title: 'رفض' }] }); }
      }
      m.from = ws.user;
      // Targeted signaling (m.to): used for the second room-call accept so
      // only that caller gets 'busy' instead of the whole room.
      if (m.t === 'sig' && m.to) { for (const c of set) if (c !== ws && c.readyState === 1 && c.user === m.to) c.send(JSON.stringify(m)); }
      else for (const c of set) if (c !== ws && c.readyState === 1) c.send(JSON.stringify(m));
    }
  });
  ws.on('close', () => { const joined = [...rooms.entries()].filter(([, set]) => set.has(ws)).map(([room]) => room); presence(ws, false); leaveAll(ws); for (const room of joined) broadcastMembers(room); });
});
setInterval(() => wss.clients.forEach(c => { if (!c.alive) return c.terminate(); c.alive = false; c.ping(); }), 30000);
async function boot() {
  await loadStore(); // MongoDB Atlas when MONGODB_URI is set, else db.json
  initPush(); // Web Push (free) when VAPID keys are set; otherwise disabled, missed calls still work
  server.listen(E.PORT || 8080, () => console.log('Chatly server listening on port ' + (E.PORT || 8080)));
}
boot();
