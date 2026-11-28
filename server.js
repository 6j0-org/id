import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { createHash, createHmac, randomBytes, randomUUID, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { newChallenge, verifyRegistration, verifyAssertion, WebAuthnError } from './webauthn.js';
import { db } from './db.js';
import { jwks, signToken } from './tokens.js';
import { usernamePii } from './public/pii.js';

const PORT = Number(process.env.PORT || 4000);
// Passkeys are bound to this origin and RP ID. Set ORIGIN (e.g. https://id.6j0.org) in production.
// RP_ID defaults to the ORIGIN hostname. Keep it that way: an RP ID of the parent domain would let every app
// subdomain use these passkeys (and their PRF output) directly, which is what this service exists to prevent.
const originOf = (req) => process.env.ORIGIN || `${req.headers['x-forwarded-proto'] || 'http'}://${req.headers.host}`;
const rpIdOf = (req) => process.env.RP_ID || new URL(originOf(req)).hostname;
const MAX_SEALED = 4 * 1024;

// The apps allowed to sign in here: APPS="bored=https://bored.6j0.org,chorechart=https://chorechart.6j0.org".
// The name is the token audience and goes into each app's key derivation, so never rename or reuse one.
// After sign-in the browser is sent to exactly this origin, never to a URL from the request.
const APPS = Object.fromEntries(String(process.env.APPS || '').split(',').map(s => s.trim()).filter(Boolean).map(entry => {
  const [name, origin] = entry.split('=');
  if (!/^[a-z0-9-]{1,32}$/.test(name || '')) throw new Error(`APPS: bad app name in "${entry}"`);
  const u = new URL(origin);
  if (u.origin !== origin || !['https:', 'http:'].includes(u.protocol)) throw new Error(`APPS: "${origin}" must be a bare origin like https://app.example`);
  return [name, origin];
}));
if (!Object.keys(APPS).length) console.warn('APPS is empty: no app can sign in. Example: APPS=bored=http://localhost:3000');

// Unsaved identities ("Just start") that nobody has used for this many days are deleted, and apps are told, like any
// deleted identity. 0 keeps them forever. Apps re-run sign-in more often than this for unsaved identities (the token's
// saved claim says which), and each sign-in counts as use.
const UNSAVED_TTL_DAYS = Number(process.env.UNSAVED_TTL_DAYS ?? 90);
if (!Number.isInteger(UNSAVED_TTL_DAYS) || UNSAVED_TTL_DAYS < 0) throw new Error('UNSAVED_TTL_DAYS must be a whole number of days, or 0 to keep unsaved identities forever');

// Adding passkeys is off until PRF works in the passkey managers people use (a passkey without it can't unlock
// anything). Existing passkeys still sign in, confirm it's the owner, and can be removed. Same as PASSKEYS_ENABLED in
// public/id.js, which hides passkey sign-in and the "Add a passkey" button.
const PASSKEYS_ENABLED = false;

// ---------- helpers ----------

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

const q = (sql) => db.prepare(sql);

function parseCookies(header = '') {
  return Object.fromEntries(header.split(';').map(c => c.trim().split('=')).filter(p => p[0]).map(([k, ...v]) => [k, decodeURIComponent(v.join('='))]));
}

async function readJson(req) {
  let size = 0; const chunks = [];
  for await (const c of req) {
    size += c.length;
    if (size > 64 * 1024) throw new HttpError(413, 'Body too large');
    chunks.push(c);
  }
  if (!chunks.length) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { throw new HttpError(400, 'Invalid JSON'); }
}

function send(res, status, body, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(body));
}

const secureFlag = () => (String(process.env.ORIGIN || '').startsWith('https:') ? '; Secure' : '');

// Record that an identity was used (at most once an hour), so unsaved ones in use aren't deleted.
const seen = (userId) => q(`UPDATE users SET last_seen_at = datetime('now')
  WHERE id = ? AND (last_seen_at IS NULL OR last_seen_at < datetime('now', '-1 hour'))`).run(userId);

function newSession(userId) {
  const token = randomBytes(24).toString('hex');
  q('INSERT INTO sessions (token, user_id) VALUES (?, ?)').run(token, userId);
  seen(userId);
  return { 'Set-Cookie': `sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${60 * 60 * 24 * 30}${secureFlag()}` };
}

// Encrypted values from the browser look like "iv.ciphertext" in base64url. The server never decrypts them.
function sealed(v, field) {
  if (typeof v !== 'string' || v.length > MAX_SEALED || !/^[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+$/.test(v)) throw new HttpError(400, `Bad ${field}`);
  return v;
}

function tx(fn) {
  db.exec('BEGIN');
  try { const r = fn(); db.exec('COMMIT'); return r; }
  catch (e) { db.exec('ROLLBACK'); throw e; }
}

// ---------- passwords (being retired) ----------
// Existing usernames + passwords still sign in, but new ones can't be made: people switch to an account key instead.
// The browser never sends the password (see public/id.js): it sends authKey = HKDF(Argon2id(password, salt, kdf)),
// which we hash again with scrypt. The key that unwraps the root secret is a different HKDF output and stays in the
// browser. Anyone with the database can still guess weak passwords offline, which is one reason they're going.

const scryptAsync = promisify(scrypt);
const SCRYPT = { N: 16384, r: 8, p: 1 };
// The Argon2id cost new passwords used, which unknown usernames are given (with a fake salt) so they look real.
const KDF = { alg: 'argon2id', m: 65536, t: 3, p: 1 }; // m in KiB: 64 MiB
const USERNAME_RE = /^[a-z0-9][a-z0-9._-]{2,31}$/;
function username(v) {
  const u = String(v ?? '').trim().toLowerCase();
  // An invalid username with personal info in it (most often an email address) gets the reason why: it can't
  // belong to anyone, so saying so reveals nothing.
  if (!USERNAME_RE.test(u)) throw new HttpError(400, usernamePii(u) || 'Usernames are 3–32 letters, numbers, dots, dashes or underscores, starting with a letter or number.');
  return u;
}
function bytes64(v, field, length) {
  if (typeof v !== 'string' || !/^[A-Za-z0-9_-]+$/.test(v) || Buffer.from(v, 'base64url').length !== length) throw new HttpError(400, `Bad ${field}`);
  return v;
}

async function hashAuthKey(authKey) {
  const salt = randomBytes(16);
  const hash = await scryptAsync(Buffer.from(authKey, 'base64url'), salt, 32, SCRYPT);
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString('base64url')}$${hash.toString('base64url')}`;
}
async function checkAuthKey(authKey, stored) {
  const [, N, r, p, salt, hash] = stored.split('$');
  const got = await scryptAsync(Buffer.from(authKey, 'base64url'), Buffer.from(salt, 'base64url'), 32, { N: +N, r: +r, p: +p });
  return timingSafeEqual(got, Buffer.from(hash, 'base64url'));
}
// Checked against for unknown usernames, so they take as long as wrong passwords.
const DUMMY_HASH = await hashAuthKey(randomBytes(32).toString('base64url'));

// Unknown usernames get a stable fake salt, so /prelogin doesn't reveal which usernames exist.
const fakeSaltKey = q("SELECT value FROM meta WHERE key = 'fake_salt_key'").get()?.value || (() => {
  const v = randomBytes(32).toString('base64url');
  q("INSERT INTO meta (key, value) VALUES ('fake_salt_key', ?)").run(v);
  return v;
})();
const fakeSalt = (name) => createHmac('sha256', fakeSaltKey).update(name).digest().subarray(0, 16).toString('base64url');

// Fixed-window rate limits, in memory (one replica, like the passkey challenges).
const attempts = new Map(); // key -> { n, reset }
const LIMIT_WINDOW_MS = 15 * 60 * 1000;
function limit(key, max) {
  const now = Date.now();
  if (attempts.size > 10000) for (const [k, v] of attempts) if (v.reset < now) attempts.delete(k);
  let a = attempts.get(key);
  if (!a || a.reset < now) attempts.set(key, a = { n: 0, reset: now + LIMIT_WINDOW_MS });
  if (++a.n > max) throw new HttpError(429, 'Too many attempts. Wait 15 minutes and try again.');
}
// Behind a reverse proxy, set TRUST_PROXY=1 so limits apply per client rather than to the proxy.
const clientIp = (req) => (process.env.TRUST_PROXY && String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress;

// ---------- account keys ----------
// The browser derives lookup, authKey, and a wrapping key from the account key (see public/id.js) and sends the first
// two. The key has 130 random bits, so a plain SHA-256 of each is enough: nobody can guess their way back to it.
const sha256 = (b64) => createHash('sha256').update(Buffer.from(b64, 'base64url')).digest('base64url');
const sameHash = (a, b) => timingSafeEqual(Buffer.from(a, 'base64url'), Buffer.from(b, 'base64url'));
const accountKeyFields = (body) => ({
  lookupHash: sha256(bytes64(body.lookup, 'lookup', 32)),
  authHash: sha256(bytes64(body.authKey, 'auth key', 32)),
  wrappedRoot: sealed(body.wrappedRoot, 'wrapped root'),
});

// ---------- ways to sign in ----------
const signInMethods = (userId) => q('SELECT COUNT(*) n FROM passkeys WHERE user_id = ?').get(userId).n
  + q('SELECT COUNT(*) n FROM passwords WHERE user_id = ?').get(userId).n
  + q('SELECT COUNT(*) n FROM account_keys WHERE user_id = ?').get(userId).n;
// Passkeys never stand alone: PRF still fails on some devices and passkey managers, and a passkey without it can
// sign in but can't unlock anything. So adding one needs an account key (or, for now, a password) to fall back on.
const hasFallback = (userId) => Boolean(q('SELECT 1 FROM account_keys WHERE user_id = ?').get(userId)
  || q('SELECT 1 FROM passwords WHERE user_id = ?').get(userId));

// Anonymous daily counts, for deciding when an old method can go (stats.js). Never anything that names a person.
const count = (event) => q(`INSERT INTO daily_counts (day, event, n) VALUES (date('now'), ?, 1)
  ON CONFLICT (day, event) DO UPDATE SET n = n + 1`).run(event);
// What the browser said about PRF at an account key or password sign-in (getClientCapabilities): true, false, or
// null when it can't tell. It's what passkeys would get on that browser, before any password manager steps in.
const countPrf = (v) => count(`prf-capable:${v === true ? 'yes' : v === false ? 'no' : 'unknown'}`);

// A fresh check that it's the owner, not just a session, for anything that adds a way in or deletes the identity.
// proof is one of { passkey: <assertion against a challenge from /api/proof/options> }, { accountKey: { authKey } },
// or { password: { authKey } }, derived in the browser as for sign-in.
async function proveOwner(req, user, proof) {
  if (proof?.passkey) {
    const pk = q('SELECT * FROM passkeys WHERE credential_id = ? AND user_id = ?').get(String(proof.passkey.credentialId || ''), user.id);
    if (!pk) throw new HttpError(403, "That passkey isn't one of this identity's.");
    const { signCount, data } = verifyAssertion(proof.passkey, pk, webauthnCtx(req, 'proof'));
    if (data.userId !== user.id) throw new HttpError(403, 'Passkey request was for a different identity');
    q(`UPDATE passkeys SET sign_count = ?, last_used_at = datetime('now') WHERE id = ?`).run(signCount, pk.id);
  } else if (proof?.accountKey) {
    limit(`proof:${user.id}`, 10);
    const ak = q('SELECT * FROM account_keys WHERE user_id = ?').get(user.id);
    if (!ak) throw new HttpError(400, 'This identity has no account key.');
    if (!sameHash(sha256(bytes64(proof.accountKey.authKey, 'auth key', 32)), ak.auth_hash)) throw new HttpError(403, "That isn't this identity's account key.");
  } else if (proof?.password) {
    const pw = q('SELECT * FROM passwords WHERE user_id = ?').get(user.id);
    if (!pw) throw new HttpError(400, 'This identity has no password.');
    limit(`login-user:${pw.username}`, 10);
    if (!await checkAuthKey(bytes64(proof.password.authKey, 'auth key', 32), pw.auth_hash)) throw new HttpError(403, 'That password is wrong.');
  } else throw new HttpError(400, "Confirm it's you first.");
}

// saved: false for an identity made with "Just start" whose account key hasn't been saved yet (see markSaved).
const publicUser = (u) => ({ guid: u.guid, saved: Boolean(u.saved_at), ...(u.saved_at ? {} : { unsavedTtlDays: UNSAVED_TTL_DAYS }) });
// An unsaved identity's account key is only in the browser that made it. It counts as saved once the person goes
// through the save screen, replaces the key, or types it in to sign in (which shows they have it).
const markSaved = (userId) => {
  if (q(`UPDATE users SET saved_at = datetime('now') WHERE id = ? AND saved_at IS NULL`).run(userId).changes) count('save:account-key');
};
const isSaved = (userId) => Boolean(q('SELECT saved_at FROM users WHERE id = ?').get(userId)?.saved_at);
const userEntity = (guid) => ({ id: Buffer.from(guid).toString('base64url'), name: `6j0.org ${guid.slice(0, 8)}`, displayName: '6j0.org identity' });
const webauthnCtx = (req, kind) => ({ origin: originOf(req), rpId: rpIdOf(req), kind });

// ---------- routes ----------

const routes = [];
// auth: true (must be signed in) | false (no user)
const route = (method, pattern, handler, { auth = true } = {}) => {
  const keys = [];
  const re = new RegExp('^' + pattern.replace(/:(\w+)/g, (_, k) => { keys.push(k); return '(\\d+)'; }) + '$');
  routes.push({ method, re, keys, handler, auth });
};

// Create an identity with an account key: the browser generates the key and a random root secret, and sends lookup,
// authKey, and the root secret wrapped under the account key's wrapping key. unsaved: true is "Just start": the
// person hasn't seen the key yet, and the browser keeps it until they save it.
route('POST', '/api/account-key/register', async ({ req, body, res }) => {
  limit(`register:${clientIp(req)}`, 20);
  const f = accountKeyFields(body);
  const unsaved = body.unsaved === true;
  const userId = tx(() => {
    const { lastInsertRowid } = q(`INSERT INTO users (guid, saved_at, last_seen_at) VALUES (?, ${unsaved ? 'NULL' : "datetime('now')"}, datetime('now'))`).run(randomUUID());
    q(`INSERT INTO account_keys (user_id, lookup_hash, auth_hash, wrapped_root, last_used_at) VALUES (?, ?, ?, ?, datetime('now'))`)
      .run(lastInsertRowid, f.lookupHash, f.authHash, f.wrappedRoot);
    return lastInsertRowid;
  });
  count(unsaved ? 'create:unsaved' : 'create:account-key');
  countPrf(body.prf);
  send(res, 200, { user: publicUser(q('SELECT * FROM users WHERE id = ?').get(userId)) }, newSession(userId));
}, { auth: false });

// stored: true when the page signs in with an unsaved identity's key from its own storage, not one the person typed
// (which shows they've saved it).
route('POST', '/api/account-key/login', async ({ req, body, res }) => {
  limit(`login-ip:${clientIp(req)}`, 50);
  const lookupHash = sha256(bytes64(body.lookup, 'lookup', 32)), authHash = sha256(bytes64(body.authKey, 'auth key', 32));
  const ak = q('SELECT * FROM account_keys WHERE lookup_hash = ?').get(lookupHash);
  if (!ak || !sameHash(authHash, ak.auth_hash)) throw new HttpError(401, "That account key doesn't belong to any identity. Was it replaced, or the identity deleted?");
  const stored = body.stored === true;
  if (!stored) q(`UPDATE account_keys SET last_used_at = datetime('now') WHERE id = ?`).run(ak.id);
  count(stored ? 'signin:unsaved' : 'signin:account-key');
  if (!stored) { countPrf(body.prf); markSaved(ak.user_id); }
  const user = q('SELECT * FROM users WHERE id = ?').get(ak.user_id);
  send(res, 200, { user: publicUser(user), wrappedRoot: ak.wrapped_root }, newSession(user.id));
}, { auth: false });

// Add an account key, or replace it (the old one stops working). Needs a fresh check that it's the owner.
route('PUT', '/api/account-key', async ({ req, user, body, res }) => {
  const f = accountKeyFields(body);
  await proveOwner(req, user, body.proof);
  const had = Boolean(q('SELECT 1 FROM account_keys WHERE user_id = ?').get(user.id));
  q(`INSERT INTO account_keys (user_id, lookup_hash, auth_hash, wrapped_root) VALUES (?, ?, ?, ?)
     ON CONFLICT (user_id) DO UPDATE SET lookup_hash = excluded.lookup_hash, auth_hash = excluded.auth_hash,
       wrapped_root = excluded.wrapped_root, created_at = datetime('now'), last_used_at = NULL`)
    .run(user.id, f.lookupHash, f.authHash, f.wrappedRoot);
  // "add" from a password is someone moving off passwords; from passkeys only, someone getting a fallback.
  count(had ? 'replace:account-key' : q('SELECT 1 FROM passwords WHERE user_id = ?').get(user.id) ? 'add:account-key:from-password' : 'add:account-key:from-passkey');
  markSaved(user.id); // the new key went through the save screen
  send(res, 200, { ok: true });
});

// "Just start": the person saved their identity's account key (the page showed it and had them type its last 4
// characters back), so the page can forget it.
route('POST', '/api/account-key/saved', async ({ user, res }) => {
  markSaved(user.id);
  send(res, 200, { ok: true });
});

route('POST', '/api/passkey/login/options', async ({ req, res }) => {
  send(res, 200, { challenge: newChallenge('login'), rpId: rpIdOf(req) });
}, { auth: false });

route('POST', '/api/passkey/login/verify', async ({ req, body, res }) => {
  const pk = q('SELECT * FROM passkeys WHERE credential_id = ?').get(String(body.credentialId || ''));
  if (!pk) throw new HttpError(401, "This passkey isn't registered with 6j0.org. Was the identity deleted?");
  const { signCount } = verifyAssertion(body, pk, webauthnCtx(req, 'login'));
  const user = q('SELECT * FROM users WHERE id = ?').get(pk.user_id);
  if (body.userHandle && Buffer.from(body.userHandle, 'base64url').toString() !== user.guid) throw new HttpError(401, 'Passkey user mismatch');
  q(`UPDATE passkeys SET sign_count = ?, last_used_at = datetime('now') WHERE id = ?`).run(signCount, pk.id);
  count('signin:passkey');
  send(res, 200, { user: publicUser(user), wrappedRoot: pk.wrapped_root }, newSession(user.id));
}, { auth: false });

// Add a passkey: the browser unlocks the root secret (which proves it's the owner), then wraps it for the new passkey.
// There's no way to create an identity with only a passkey (see hasFallback).
route('POST', '/api/passkey/add/options', async ({ req, user, res }) => {
  if (!PASSKEYS_ENABLED) throw new HttpError(403, 'Adding passkeys is turned off for now. Sign in with your account key.');
  if (!hasFallback(user.id)) throw new HttpError(409, 'Add an account key first, so a passkey that stops working can’t lock you out.');
  if (!isSaved(user.id)) throw new HttpError(409, 'Save your account key first, so a passkey that stops working can’t lock you out.');
  send(res, 200, {
    challenge: newChallenge('add', { userId: user.id }),
    rp: { id: rpIdOf(req), name: '6j0.org' },
    user: userEntity(user.guid),
    existing: q('SELECT credential_id FROM passkeys WHERE user_id = ?').all(user.id).map(p => p.credential_id),
  });
});

route('POST', '/api/passkey/add/verify', async ({ req, user, body, res }) => {
  if (!PASSKEYS_ENABLED) throw new HttpError(403, 'Adding passkeys is turned off for now. Sign in with your account key.');
  const reg = verifyRegistration(body, webauthnCtx(req, 'add'));
  if (reg.data.userId !== user.id) throw new HttpError(403, 'Passkey request was for a different identity');
  await proveOwner(req, user, body.proof);
  if (!hasFallback(user.id)) throw new HttpError(409, 'Add an account key first, so a passkey that stops working can’t lock you out.');
  if (!isSaved(user.id)) throw new HttpError(409, 'Save your account key first, so a passkey that stops working can’t lock you out.');
  q(`INSERT INTO passkeys (user_id, credential_id, public_key, alg, sign_count, wrapped_root) VALUES (?, ?, ?, ?, ?, ?)`)
    .run(user.id, reg.credentialId, reg.publicKey, reg.alg, reg.signCount, sealed(body.wrappedRoot, 'wrapped root'));
  count('add:passkey');
  send(res, 200, { ok: true });
});

// Step 1 of password sign-in: the Argon2id salt and cost for a username (fake but stable ones if it doesn't exist).
route('POST', '/api/password/prelogin', async ({ req, body, res }) => {
  limit(`prelogin:${clientIp(req)}`, 200);
  const name = username(body.username);
  const pw = q('SELECT salt, kdf FROM passwords WHERE username = ?').get(name);
  send(res, 200, pw ? { salt: pw.salt, kdf: JSON.parse(pw.kdf) } : { salt: fakeSalt(name), kdf: KDF });
}, { auth: false });

// Step 2: check authKey. Unknown username and wrong password get the same answer. accountKey says whether the
// identity has one yet, so the page knows to offer the switch.
route('POST', '/api/password/login', async ({ req, body, res }) => {
  const name = username(body.username);
  limit(`login-ip:${clientIp(req)}`, 50);
  limit(`login-user:${name}`, 10);
  const authKey = bytes64(body.authKey, 'auth key', 32);
  const pw = q('SELECT * FROM passwords WHERE username = ?').get(name);
  const ok = await checkAuthKey(authKey, pw?.auth_hash || DUMMY_HASH);
  if (!pw || !ok) throw new HttpError(401, 'Wrong username or password.');
  q(`UPDATE passwords SET last_used_at = datetime('now') WHERE id = ?`).run(pw.id);
  count('signin:password');
  countPrf(body.prf);
  const user = q('SELECT * FROM users WHERE id = ?').get(pw.user_id);
  const accountKey = Boolean(q('SELECT 1 FROM account_keys WHERE user_id = ?').get(user.id));
  send(res, 200, { user: publicUser(user), wrappedRoot: pw.wrapped_root, accountKey }, newSession(user.id));
}, { auth: false });

// Removing the password needs an account key to take its place (never leave passkeys on their own).
route('DELETE', '/api/password', async ({ user, res }) => {
  if (!q('SELECT 1 FROM account_keys WHERE user_id = ?').get(user.id))
    throw new HttpError(409, "Switch to an account key before removing your password, or you could lose your identity and every app's data.");
  if (q('DELETE FROM passwords WHERE user_id = ?').run(user.id).changes) count('remove:password');
  send(res, 200, { ok: true });
});

// My ways to sign in, for the manage page.
route('GET', '/api/methods', async ({ user, res }) => {
  send(res, 200, {
    accountKey: q('SELECT created_at, last_used_at FROM account_keys WHERE user_id = ?').get(user.id) || null,
    password: q('SELECT username, created_at, last_used_at FROM passwords WHERE user_id = ?').get(user.id) || null,
    passkeys: q('SELECT id, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY id').all(user.id),
  });
});

// Everything the page needs to confirm it's the owner (proveOwner) and unlock the root secret with any of them.
route('POST', '/api/proof/options', async ({ req, user, res }) => {
  const ak = q('SELECT wrapped_root FROM account_keys WHERE user_id = ?').get(user.id);
  const pw = q('SELECT username, salt, kdf, wrapped_root FROM passwords WHERE user_id = ?').get(user.id);
  send(res, 200, {
    challenge: newChallenge('proof', { userId: user.id }), rpId: rpIdOf(req),
    passkeys: q('SELECT credential_id, wrapped_root FROM passkeys WHERE user_id = ?').all(user.id)
      .map(p => ({ credentialId: p.credential_id, wrappedRoot: p.wrapped_root })),
    accountKey: ak ? { wrappedRoot: ak.wrapped_root } : null,
    password: pw ? { username: pw.username, salt: pw.salt, kdf: JSON.parse(pw.kdf), wrappedRoot: pw.wrapped_root } : null,
  });
});

route('DELETE', '/api/passkeys/:id', async ({ user, params, res }) => {
  if (signInMethods(user.id) <= 1) throw new HttpError(409, "That's your only way to sign in. Add an account key before removing it, or you'll lose your identity and every app's data.");
  const r = q('DELETE FROM passkeys WHERE id = ? AND user_id = ?').run(params.id, user.id);
  if (!r.changes) throw new HttpError(404, 'Passkey not found');
  send(res, 200, { ok: true });
});

// The page reports a passkey that turned out not to do PRF (the browser can't tell in advance when a password
// manager takes over the prompt), so we know how often that still happens. during: add | signin | unlock.
route('POST', '/api/stats/prf-unsupported', async ({ req, body, res }) => {
  limit(`stats:${clientIp(req)}`, 20);
  const during = ['add', 'signin', 'unlock'].includes(body.during) ? body.during : 'other';
  count(`prf-unsupported:${during}`);
  send(res, 200, { ok: true });
}, { auth: false });

route('POST', '/api/logout', async ({ req, res }) => {
  const { sid } = parseCookies(req.headers.cookie);
  if (sid) q('DELETE FROM sessions WHERE token = ?').run(sid);
  send(res, 200, { ok: true }, { 'Set-Cookie': `sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secureFlag()}` });
}, { auth: false });

route('GET', '/api/me', async ({ user, res }) => send(res, 200, publicUser(user)));

// The apps that can sign in here (for the "continue to …" screen and the key handoff).
route('GET', '/api/apps', async ({ res }) => send(res, 200, APPS), { auth: false });

// Sign the browser in to an app. The browser derives that app's key itself and encrypts it to the app page's
// ephemeral public key; the server only issues the signed token and says where to send it.
route('POST', '/api/authorize', async ({ req, user, body, res }) => {
  const app = String(body.app || '');
  if (!Object.hasOwn(APPS, app)) throw new HttpError(400, `Unknown app "${app}"`);
  const nonce = String(body.nonce || '');
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(nonce)) throw new HttpError(400, 'Bad nonce');
  // saved: false means the identity can still be lost with this browser's data: apps show a warning that links to
  // <ID_ORIGIN>/#save.
  const token = signToken({ iss: originOf(req), sub: user.guid, aud: app, nonce, saved: Boolean(user.saved_at) });
  send(res, 200, { token, origin: APPS[app] });
});

// ---------- deleting an identity ----------
// Deleting an identity deletes it here (its account key, passkeys, password, and sessions go with it) and then tells every app in
// APPS, so each one erases its account for this identity: a POST of { token } to <app origin>/api/id/deleted, where
// token is signed like a sign-in token ({ iss, sub, aud, iat, exp, jti }) but has no nonce and carries
// events: { "6j0/v1/identity-deleted": {} }, so neither kind can stand in for the other. The app answers 2xx once it
// has erased the account (or never had one). Notices are kept in deletion_notices and retried with backoff (a minute,
// doubling, at most 12 hours apart) for 30 days, then dropped with a log line naming the app and identity, so its
// operator can erase it by hand. Apps added to APPS later never hear about it; they never had the account.
const DELETED_EVENT = '6j0/v1/identity-deleted';
const NOTICE_GIVE_UP_MS = 30 * 24 * 3600 * 1000, NOTICE_MAX_DELAY_MS = 12 * 3600 * 1000;

// Deleting needs a fresh check that it's the owner, not just a session: { proof }, as for proveOwner, with a passkey
// assertion against a challenge from /api/proof/options, or the account key's or password's auth key.
route('POST', '/api/identity/delete', async ({ req, user, body, res }) => {
  await proveOwner(req, user, body.proof);
  deleteIdentity(user, originOf(req));
  sendNotices().catch(e => console.error('deletion notices', e));
  send(res, 200, { ok: true }, { 'Set-Cookie': `sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secureFlag()}` });
});

// Delete the identity (its ways in and sessions go with it) and queue a notice for every app.
function deleteIdentity(user, iss) {
  const now = Date.now();
  tx(() => {
    const add = q('INSERT INTO deletion_notices (app, sub, iss, next_at, created_at) VALUES (?, ?, ?, ?, ?)');
    for (const app of Object.keys(APPS)) add.run(app, user.guid, iss, now, now);
    q('DELETE FROM users WHERE id = ?').run(user.id);
  });
}

// Unsaved identities nobody has used for UNSAVED_TTL_DAYS: their browser data is most likely gone, and with it the
// only copy of the account key, so nobody can ever sign in to them again. Delete them like any other, so apps erase
// the accounts too. The notices need this server's origin, so this only runs when ORIGIN is set.
function expireUnsaved() {
  if (!UNSAVED_TTL_DAYS || !process.env.ORIGIN) return;
  const stale = q(`SELECT id, guid FROM users WHERE saved_at IS NULL AND last_seen_at < datetime('now', ?)`).all(`-${UNSAVED_TTL_DAYS} days`);
  for (const user of stale) { deleteIdentity(user, process.env.ORIGIN); count('expire:unsaved'); }
  if (stale.length) {
    console.log(`Deleted ${stale.length} unsaved identit${stale.length === 1 ? 'y' : 'ies'} unused for ${UNSAVED_TTL_DAYS} days`);
    sendNotices().catch(e => console.error('deletion notices', e));
  }
}

let sendingNotices = false;
async function sendNotices() {
  if (sendingNotices) return;
  sendingNotices = true;
  try {
    for (const n of q('SELECT * FROM deletion_notices WHERE next_at <= ? ORDER BY id LIMIT 100').all(Date.now())) {
      const origin = APPS[n.app];
      let ok = !origin; // an app taken out of APPS can't be told
      if (origin) {
        try {
          const token = signToken({ iss: n.iss, sub: n.sub, aud: n.app, events: { [DELETED_EVENT]: {} } });
          const r = await fetch(`${origin}/api/id/deleted`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token }),
            redirect: 'error', signal: AbortSignal.timeout(10000),
          });
          ok = r.ok;
          if (!ok) console.warn(`Deletion notice ${n.id} to ${n.app}: HTTP ${r.status}`);
        } catch (e) { console.warn(`Deletion notice ${n.id} to ${n.app}: ${e.message}`); }
      }
      if (ok) q('DELETE FROM deletion_notices WHERE id = ?').run(n.id);
      else if (Date.now() - n.created_at > NOTICE_GIVE_UP_MS) {
        q('DELETE FROM deletion_notices WHERE id = ?').run(n.id);
        console.error(`Gave up telling ${n.app} that identity ${n.sub} was deleted. Erase its account there by hand.`);
      } else {
        q('UPDATE deletion_notices SET attempts = attempts + 1, next_at = ? WHERE id = ?')
          .run(Date.now() + Math.min(60_000 * 2 ** n.attempts, NOTICE_MAX_DELAY_MS), n.id);
      }
    }
  } finally { sendingNotices = false; }
}
setInterval(() => sendNotices().catch(e => console.error('deletion notices', e)), 60_000).unref();
sendNotices().catch(e => console.error('deletion notices', e));

if (UNSAVED_TTL_DAYS && !process.env.ORIGIN) console.warn('ORIGIN is unset, so unused unsaved identities are never deleted (UNSAVED_TTL_DAYS).');
setInterval(() => { try { expireUnsaved(); } catch (e) { console.error('expiring unsaved identities', e); } }, 3600_000).unref();
try { expireUnsaved(); } catch (e) { console.error('expiring unsaved identities', e); }

route('GET', '/.well-known/jwks.json', async ({ res }) => {
  res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=300', 'Access-Control-Allow-Origin': '*' });
  res.end(JSON.stringify(jwks));
}, { auth: false });

route('GET', '/healthz', async ({ res }) => send(res, 200, { ok: true }), { auth: false });

// ---------- server ----------

const STATIC = {
  '/': 'index.html', '/index.html': 'index.html', '/authorize': 'index.html', '/id.js': 'id.js', '/style.css': 'style.css',
  '/pii.js': 'pii.js', '/libphonenumber.js': 'libphonenumber.js',
};
// Files from npm packages (pinned in package.json; see README "Third-party code") are absolute file: URLs.
// @noble/hashes: Argon2id for passwords. The page imports argon2.js, which imports the rest by relative path.
const NOBLE_FILES = ['argon2.js', 'blake2.js', '_blake.js', '_md.js', '_u64.js', 'utils.js'];
const NOBLE_DIR = new URL('.', import.meta.resolve('@noble/hashes/argon2.js'));
for (const f of NOBLE_FILES) STATIC[`/lib/noble-hashes/${f}`] = new URL(f, NOBLE_DIR);
// @devopscoop/eat-the-pii: personal info in usernames (public/pii.js). One file, plus libphonenumber-js's one-file
// bundle, which public/libphonenumber.js wraps for it.
STATIC['/lib/eat-the-pii.js'] = new URL(import.meta.resolve('@devopscoop/eat-the-pii'));
STATIC['/lib/libphonenumber-min.js'] = new URL('bundle/libphonenumber-min.js', import.meta.resolve('libphonenumber-js/package.json'));
const MIME = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8' };

// This page holds every identity's root secret while it's open: same-origin scripts only, no framing. The one
// inline script, the import map in index.html, is allowed by its hash, worked out from the file itself.
const IMPORT_MAP = readFileSync(new URL('./public/index.html', import.meta.url), 'utf8').match(/<script type="importmap">([\s\S]*?)<\/script>/)[1];
const CSP = `default-src 'self'; script-src 'self' 'sha256-${createHash('sha256').update(IMPORT_MAP).digest('base64')}'; ` +
  "style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  try {
    if (req.method === 'GET' && STATIC[url.pathname]) {
      const file = STATIC[url.pathname];
      res.writeHead(200, {
        'Content-Type': MIME[String(file).split('.').pop()], 'Cache-Control': 'no-cache',
        'Content-Security-Policy': CSP, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
        'Cross-Origin-Opener-Policy': 'same-origin',
      });
      return res.end(await readFile(file instanceof URL ? file : new URL('./public/' + file, import.meta.url)));
    }
    for (const r of routes) {
      const m = r.method === req.method && url.pathname.match(r.re);
      if (!m) continue;
      const params = Object.fromEntries(r.keys.map((k, i) => [k, Number(m[i + 1])]));
      let user = null;
      if (r.auth) {
        const { sid } = parseCookies(req.headers.cookie);
        user = (sid && q('SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?').get(sid)) || null;
        if (!user) throw new HttpError(401, 'Please sign in');
        seen(user.id);
      }
      // Basic CSRF guard: state-changing requests must be same-origin JSON.
      if (req.method !== 'GET' && !String(req.headers['content-type'] || '').startsWith('application/json'))
        throw new HttpError(415, 'Expected application/json');
      const body = req.method === 'GET' ? {} : await readJson(req);
      return await r.handler({ req, res, user, params, body });
    }
    throw new HttpError(404, 'Not found');
  } catch (e) {
    if (e instanceof WebAuthnError) e = new HttpError(400, e.message);
    if (!(e instanceof HttpError)) console.error(e);
    send(res, e.status || 500, { error: e instanceof HttpError ? e.message : 'Something went wrong' });
  }
});

server.listen(PORT, () => console.log(`6j0.org identity → http://localhost:${PORT} (apps: ${Object.keys(APPS).join(', ') || 'none'})`));
