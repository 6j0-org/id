// 6j0.org ID: one sign-in for every 6j0.org app, and a separate encryption key for each of them.
//
// Ways to sign in, each of which wraps the ID's random 256-bit *root secret* under a key only it can make. The
// server stores one wrapped copy per way and never sees the root secret.
// - Account key (every new ID): a random secret this page generates, 26 Crockford base32 characters (130
//   bits) plus 2 check characters, shown as 6J0-XXXX-…. It needs no username: HKDF turns it into a *lookup* (finds
//   the ID), an *auth key* (proves it), and a key-encryption key that never leaves the browser. It's random,
//   so no slow key derivation is needed, and nobody can guess it.
// - Passkeys: each yields a secret via the WebAuthn PRF extension, which HKDF turns into a key-encryption key. PRF
//   still fails with some passkey managers, so a passkey can only be added next to an account key (or password).
// - Username + password (being retired: existing ones sign in, new ones can't be made, and people are asked to
//   switch to an account key). The page runs Argon2id(password, salt) and splits the result with HKDF into an auth
//   key, sent to sign in, and a key-encryption key, which isn't. WebCrypto has no Argon2, so it comes from
//   @noble/hashes (npm, pinned; the server serves it from node_modules at /lib/noble-hashes/). Its Argon2 isn't
//   covered by noble's audit; it was checked against Node's OpenSSL Argon2id before adopting it.

import { argon2idAsync } from '/lib/noble-hashes/argon2.js';
import { usernamePii } from './pii.js';
// - After sign-in the root secret is kept in IndexedDB as a non-extractable HKDF key, so later visits from apps sign
//   in without another passkey prompt. Signing out here deletes it.
// - "Just start" makes an ID the same way, but skips showing the account key: the page keeps the key itself in
//   IndexedDB (see "unsaved IDs" below) and signs in with it when the session runs out, until the person saves
//   it. Until then, clearing this browser's data loses the ID.
// - App key = HKDF(root, salt "6j0-id", info "6j0/v1/app/<app>"), 32 bytes. Every app gets a different key, and no
//   app can compute another's: only this origin can use the passkey and the root secret.
//
// Sign-in handoff (/authorize?app=<name>&nonce=<random>&epk=<x>.<y>)
// 1. The app page makes an ephemeral ECDH P-256 key pair, remembers it with the nonce, and sends the public half here.
// 2. This page asks the server for a signed token (aud = app, nonce), derives the app key, and encrypts it to the app:
//    ECDH(our ephemeral private, app's public) → HKDF(salt = nonce, info "6j0/v1/handoff/<app>") → AES-256-GCM.
// 3. It redirects to the app's registered origin (from the server, never from the URL) with everything in the
//    fragment, which browsers don't send to servers: #id_token=…&epk=<x>.<y>&key=<iv.ciphertext>&state=<nonce>
// The app's server verifies the token against /.well-known/jwks.json; only the app's page can decrypt the key.

const subtle = crypto.subtle;

// Passkey sign-in and adding passkeys are hidden until PRF works in the passkey managers people use (a passkey without
// it can't unlock anything). Existing passkeys still show on the manage page, where they can be removed or used to
// confirm it's you. Flip this, and PASSKEYS_ENABLED in server.js, to bring them back.
const PASSKEYS_ENABLED = false;

// Usernames (old IDs only) never contain personal info. At sign-in, an invalid one that does (most often an
// email address) gets a warning saying what usernamePii (./pii.js, shared with the server) found. Same as server.js.
const USERNAME_RE = /^[a-z0-9][a-z0-9._-]{2,31}$/i;
const te = new TextEncoder();

// What password managers save account keys under, so they autofill on the sign-in page like any login.
const AK_USERNAME ='6j0.org account key';

class PrfUnsupportedError extends Error {
  constructor() { super("This browser or passkey manager can't create the encryption key 6j0.org needs."); }
}

// ---------- encoding / AES-GCM ----------
const b64u = {
  enc: (buf) => {
    const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    let s = ''; for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  },
  dec: (str) => {
    const s = atob(str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4));
    return Uint8Array.from(s, c => c.charCodeAt(0));
  },
};

async function seal(key, bytes) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return `${b64u.enc(iv)}.${b64u.enc(await subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes))}`;
}
async function openBytes(key, sealedStr) {
  const [iv, ct] = String(sealedStr).split('.');
  return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: b64u.dec(iv) }, key, b64u.dec(ct)));
}
async function hkdfAes(secret, salt, info) {
  const base = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: te.encode(salt), info: te.encode(info) },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

// ---------- PRF ----------
let prfSaltCache;
const prfSalt = async () => (prfSaltCache ||= new Uint8Array(await subtle.digest('SHA-256', te.encode('6j0-id-root-v1'))));
const kekFromPrf = (prf) => hkdfAes(new Uint8Array(prf), '6j0-id', 'root-kek-v1');

async function prfSupport() {
  if (!window.isSecureContext || !window.PublicKeyCredential) return false;
  try {
    const caps = await PublicKeyCredential.getClientCapabilities?.();
    if (caps && 'extension:prf' in caps) return Boolean(caps['extension:prf']);
  } catch {}
  return null;
}

async function prfFromGet(allow) {
  const cred = await navigator.credentials.get({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)), // not sent to the server; this is only to read PRF
    allowCredentials: allow.map(id => ({ type: 'public-key', id: b64u.dec(id) })),
    userVerification: 'required', timeout: 120000,
    extensions: { prf: { eval: { first: await prfSalt() } } },
  } });
  const prf = cred.getClientExtensionResults().prf?.results?.first;
  if (!prf) throw noPrf('add');
  return { prf, credentialId: b64u.enc(cred.rawId) };
}

// A passkey turned out not to do PRF: tell the server (an anonymous count, so we know when passkeys can stand alone)
// and return the error to throw.
function noPrf(during) {
  fetch('/api/stats/prf-unsupported', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ during }) }).catch(() => {});
  return new PrfUnsupportedError();
}

async function createPasskey(opts, exclude = []) {
  const cred = await navigator.credentials.create({ publicKey: {
    challenge: b64u.dec(opts.challenge),
    rp: opts.rp,
    user: { id: b64u.dec(opts.user.id), name: opts.user.name, displayName: opts.user.displayName },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    excludeCredentials: exclude.map(id => ({ type: 'public-key', id: b64u.dec(id) })),
    attestation: 'none', timeout: 120000,
    extensions: { prf: { eval: { first: await prfSalt() } } },
  } });
  const ext = cred.getClientExtensionResults();
  if (!ext.prf?.enabled) throw noPrf('add');
  const credentialId = b64u.enc(cred.rawId);
  // Some authenticators only return PRF output on get(), so ask once more (after another tap) if needed.
  let prf = ext.prf.results?.first;
  if (!prf) { await nextStep('Confirm your new passkey once more to finish setting up encryption.'); prf = (await prfFromGet([credentialId])).prf; }
  const r = cred.response;
  return {
    prf,
    payload: {
      credentialId,
      clientDataJSON: b64u.enc(r.clientDataJSON),
      authenticatorData: b64u.enc(r.getAuthenticatorData()),
      publicKey: b64u.enc(r.getPublicKey()),
      alg: r.getPublicKeyAlgorithm(),
    },
  };
}

// ---------- account keys ----------
const AK_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // Crockford base32: no I, L, O, or U
const AK_BODY = 26; // × 5 bits = 130 bits

class AccountKeyError extends Error {}

// 2 check characters (10 bits) from SHA-256, so a typo is caught here instead of looking like a wrong key.
async function akCheck(body) {
  const h = new Uint8Array(await subtle.digest('SHA-256', te.encode(`6j0-account-key:${body}`)));
  return AK_ALPHABET[h[0] & 31] + AK_ALPHABET[h[1] & 31];
}
const formatAccountKey = (chars) => `6J0-${chars.match(/.{4}/g).join('-')}`;

async function generateAccountKey() {
  // 32 symbols, so each random byte's low 5 bits pick one without bias.
  const body = Array.from(crypto.getRandomValues(new Uint8Array(AK_BODY)), b => AK_ALPHABET[b & 31]).join('');
  return formatAccountKey(body + await akCheck(body));
}

// The 26 characters that matter, from whatever was typed or pasted: case, spaces, dashes, the 6J0 prefix, and the
// look-alikes I, L (for 1) and O (for 0) don't matter.
async function parseAccountKey(input) {
  let s = String(input).toUpperCase().replace(/[^0-9A-Z]/g, '').replace(/[IL]/g, '1').replace(/O/g, '0');
  if (s.length === AK_BODY + 5 && s.startsWith('6J0')) s = s.slice(3);
  if (s.length !== AK_BODY + 2) throw new AccountKeyError('An account key has 28 letters and numbers after “6J0-”. Check that you have all of it.');
  const body = s.slice(0, AK_BODY);
  if ([...s].some(c => !AK_ALPHABET.includes(c)) || s.slice(AK_BODY) !== await akCheck(body))
    throw new AccountKeyError('That account key has a typo in it. Check it and try again.');
  return body;
}

// HKDF into three unrelated values: lookup (finds the ID) and authKey (proves it), which go to the server, and
// kek, which wraps the root secret and never leaves the browser.
async function accountKeyKeys(body) {
  const secret = te.encode(body);
  const base = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
  const bits = async (info) => b64u.enc(await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: te.encode('6j0-id'), info: te.encode(info) }, base, 256));
  return { lookup: await bits('account-key-lookup-v1'), authKey: await bits('account-key-auth-v1'), kek: await hkdfAes(secret, '6j0-id', 'account-key-kek-v1') };
}

// The body for creating or replacing an account key: lookup, authKey, and the root secret wrapped under it.
async function accountKeyBody(key, raw) {
  const { lookup, authKey, kek } = await accountKeyKeys(await parseAccountKey(key));
  return { lookup, authKey, wrappedRoot: await seal(kek, raw) };
}

// ---------- passwords (being retired: sign-in only) ----------
// Argon2id once, then HKDF into two unrelated keys: one to prove the password to the server, one to wrap the root.
// kdf comes from the server for existing passwords, so bound it: a hostile value could make the page hang.
async function passwordKeys(password, salt, kdf) {
  const { alg, m, t, p } = kdf || {};
  if (alg !== 'argon2id' || !(m >= 8 * p && m <= 1048576) || !(t >= 1 && t <= 20) || !(p >= 1 && p <= 4)) throw new Error('Unsupported password settings');
  // Async so the page stays responsive: it takes about a second on a laptop, longer on a phone.
  const bits = await argon2idAsync(te.encode(password.normalize('NFKC')), b64u.dec(salt), { m, t, p, dkLen: 32 });
  const hkdf = await subtle.importKey('raw', bits, 'HKDF', false, ['deriveBits']);
  const authKey = b64u.enc(await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: te.encode('6j0-id'), info: te.encode('password-auth-v1') }, hkdf, 256));
  const kek = await hkdfAes(bits, '6j0-id', 'password-kek-v1');
  bits.fill(0);
  return { authKey, kek };
}

// ---------- root secret storage (IndexedDB, non-extractable) ----------
function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('6j0-id', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('keys');
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function idbDo(mode, fn) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('keys', mode), req = fn(tx.objectStore('keys'));
    tx.oncomplete = () => { db.close(); resolve(req?.result); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}

let root = null; // { guid, key: CryptoKey (HKDF, deriveBits) }

async function loadRoot(guid) {
  try { const r = await idbDo('readonly', s => s.get('root')); root = r && r.guid === guid ? r : null; } catch { root = null; }
  return Boolean(root);
}
async function installRoot(guid, raw) {
  root = { guid, key: await subtle.importKey('raw', raw, 'HKDF', false, ['deriveBits']) };
  raw.fill(0);
  try { await idbDo('readwrite', s => s.put(root, 'root')); } catch {}
}
async function clearRoot() {
  root = null;
  try { await idbDo('readwrite', s => s.delete('root')); } catch {}
}

// Unsaved IDs: { guid, key } with the account key itself, the only copy there is, until the person saves it.
// Anything that can read this origin's storage can read it, but that already holds the root secret.
async function loadUnsaved() {
  try { return (await idbDo('readonly', s => s.get('unsaved'))) || null; } catch { return null; }
}
async function storeUnsaved(guid, key) {
  await idbDo('readwrite', s => s.put({ guid, key }, 'unsaved'));
}
async function clearUnsaved() {
  try { await idbDo('readwrite', s => s.delete('unsaved')); } catch {}
}

const appKeyBits = (app) => subtle.deriveBits(
  { name: 'HKDF', hash: 'SHA-256', salt: te.encode('6j0-id'), info: te.encode(`6j0/v1/app/${app}`) }, root.key, 256);

// ---------- API ----------
async function api(path, { method = 'GET', body } = {}) {
  const res = await fetch(path, {
    method,
    headers: method !== 'GET' ? { 'Content-Type': 'application/json' } : {},
    body: method !== 'GET' ? JSON.stringify(body ?? {}) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(data.error || 'Request failed'), { status: res.status });
  return data;
}

// ---------- ID flows ----------
// Each resolves once done; cancelling a dialog or passkey prompt rejects with a NotAllowedError.

async function createWithAccountKey() {
  const key = await generateAccountKey();
  return showNewAccountKey(key, 'Create your ID', 'This is your account key. It’s how you sign in: there’s no username.',
    async () => {
      const raw = crypto.getRandomValues(new Uint8Array(32));
      const res = await api('/api/account-key/register', { method: 'POST', body: { ...await accountKeyBody(key, raw), prf: await prfSupport() } });
      await installRoot(res.user.guid, raw);
      return res.user;
    });
}

// "Just start": make an ID without showing its account key, and keep the key here until it's saved (saveId).
// The browser is asked to keep this site's storage (some ask the person), since losing it loses the ID.
async function createUnsaved() {
  const key = await generateAccountKey();
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const res = await api('/api/account-key/register', { method: 'POST', body: { ...await accountKeyBody(key, raw), prf: await prfSupport(), unsaved: true } });
  await storeUnsaved(res.user.guid, key);
  await installRoot(res.user.guid, raw);
  navigator.storage?.persist?.().catch(() => {});
  return res.user;
}

// Show an unsaved ID's key, and once the person has saved it, tell the server and forget it here.
async function saveId(unsaved) {
  return showNewAccountKey(unsaved.key, 'Save your ID',
    'This is your account key. It’s how you get back in to this ID and everything in every app, on another device or after this browser’s data is cleared. There’s no username.',
    async () => {
      await api('/api/account-key/saved', { method: 'POST' });
      await clearUnsaved();
    });
}

// stored: the key came from this page's storage (an unsaved ID), not from the person, who may not have it.
async function signInWithAccountKey(input, { stored = false } = {}) {
  const { lookup, authKey, kek } = await accountKeyKeys(await parseAccountKey(input));
  const res = await api('/api/account-key/login', { method: 'POST', body: { lookup, authKey, prf: await prfSupport(), stored } });
  await installRoot(res.user.guid, await openBytes(kek, res.wrappedRoot));
  return res.user;
}

async function signIn() {
  const opts = await api('/api/passkey/login/options', { method: 'POST' });
  const cred = await navigator.credentials.get({ publicKey: {
    challenge: b64u.dec(opts.challenge), rpId: opts.rpId, userVerification: 'required', timeout: 120000,
    extensions: { prf: { eval: { first: await prfSalt() } } },
  } });
  const prf = cred.getClientExtensionResults().prf?.results?.first;
  if (!prf) throw noPrf('signin');
  const r = cred.response;
  const res = await api('/api/passkey/login/verify', { method: 'POST', body: {
    credentialId: b64u.enc(cred.rawId),
    clientDataJSON: b64u.enc(r.clientDataJSON),
    authenticatorData: b64u.enc(r.authenticatorData),
    signature: b64u.enc(r.signature),
    userHandle: r.userHandle ? b64u.enc(r.userHandle) : undefined,
  } });
  await installRoot(res.user.guid, await openBytes(await kekFromPrf(prf), res.wrappedRoot));
  return res.user;
}

// Old IDs: sign in, then (until they have one) ask to switch to an account key. "Not now" still signs in.
async function signInWithPassword(name, password) {
  const { salt, kdf } = await api('/api/password/prelogin', { method: 'POST', body: { username: name } });
  const { authKey, kek } = await passwordKeys(password, salt, kdf);
  const res = await api('/api/password/login', { method: 'POST', body: { username: name, authKey, prf: await prfSupport() } });
  const raw = await openBytes(kek, res.wrappedRoot);
  if (!res.accountKey) {
    try { await switchToAccountKey(raw, { password: { authKey } }, true); }
    catch (e) { if (e?.name !== 'NotAllowedError') throw e; }
  }
  await installRoot(res.user.guid, raw);
  return res.user;
}

// Show a new account key for raw's ID and save it on the server (adding one, or replacing the old one), with
// proof that it's the owner. hasPassword offers to remove the old username + password at the same time.
async function switchToAccountKey(raw, proof, hasPassword, replacing = false) {
  const key = await generateAccountKey();
  const [title, message] = replacing
    ? ['Your new account key', 'Your old account key stops working as soon as you save this one.']
    : hasPassword
      ? ['Switch to an account key', 'Usernames and passwords are going away. From now on, sign in with this account key instead: it can’t be guessed, and there’s no username to remember.']
      : ['Add an account key', 'If a passkey stops working, you can still sign in with this account key.'];
  return showNewAccountKey(key, title, message, async (form) => {
    await api('/api/account-key', { method: 'PUT', body: { ...await accountKeyBody(key, raw), proof } });
    if (form.removePassword?.checked) await api('/api/password', { method: 'DELETE' });
  }, { hasPassword, cancelLabel: hasPassword && !replacing ? 'Not now' : 'Cancel' });
}

// Confirm it's the owner with any way in they have (their pick, if there's more than one), for the server
// (proveOwner) and to unlock the raw root secret. Returns { proof, raw }; raw is missing when needRoot is false and a
// passkey can sign but not do PRF. The caller zeroes raw.
async function confirmOwner(message, { needRoot = true } = {}) {
  const o = await api('/api/proof/options', { method: 'POST' });
  // An unsaved ID's key is right here, and the person doesn't have it to type in.
  const unsaved = await loadUnsaved();
  if (o.accountKey && unsaved?.guid === root?.guid) {
    const { authKey, kek } = await accountKeyKeys(await parseAccountKey(unsaved.key));
    return { proof: { accountKey: { authKey } }, raw: await openBytes(kek, o.accountKey.wrappedRoot) };
  }
  const ways = [];
  if (o.accountKey) ways.push(['accountKey', 'Use my account key']);
  if (o.passkeys.length) ways.push(['passkey', 'Use a passkey']);
  if (o.password) ways.push(['password', 'Use my password']);
  const how = ways.length > 1 ? await choose('Confirm it’s you', message, ways) : ways[0]?.[0];
  if (how === 'passkey') {
    const cred = await navigator.credentials.get({ publicKey: {
      challenge: b64u.dec(o.challenge), rpId: o.rpId, userVerification: 'required', timeout: 120000,
      allowCredentials: o.passkeys.map(p => ({ type: 'public-key', id: b64u.dec(p.credentialId) })),
      extensions: { prf: { eval: { first: await prfSalt() } } },
    } });
    const credentialId = b64u.enc(cred.rawId), r = cred.response;
    const proof = { passkey: { credentialId, clientDataJSON: b64u.enc(r.clientDataJSON),
      authenticatorData: b64u.enc(r.authenticatorData), signature: b64u.enc(r.signature) } };
    const prf = cred.getClientExtensionResults().prf?.results?.first;
    if (!prf) { if (needRoot) throw noPrf('unlock'); return { proof }; }
    return { proof, raw: await openBytes(await kekFromPrf(prf), o.passkeys.find(p => p.credentialId === credentialId).wrappedRoot) };
  }
  if (how === 'accountKey') return askAccountKey('Confirm it’s you', message, async (input) => {
    const { authKey, kek } = await accountKeyKeys(await parseAccountKey(input));
    let raw;
    try { raw = await openBytes(kek, o.accountKey.wrappedRoot); } catch { throw new AccountKeyError('That isn’t the key for this ID.'); }
    return { proof: { accountKey: { authKey } }, raw };
  });
  if (how === 'password') return askPassword('Confirm it’s you', message, o.password.username, async (password) => {
    const { authKey, kek } = await passwordKeys(password, o.password.salt, o.password.kdf);
    let raw;
    try { raw = await openBytes(kek, o.password.wrappedRoot); } catch { throw new Error('That password is wrong.'); }
    return { proof: { password: { authKey } }, raw };
  });
  throw new Error('This ID has no way to sign in.');
}

async function addPasskey() {
  const { proof, raw } = await confirmOwner('Unlock your ID before adding a passkey.');
  try {
    const opts = await api('/api/passkey/add/options', { method: 'POST' });
    await nextStep('Confirmed. Now create the new passkey: on this device, your phone (scan the QR code), or a security key. It must support PRF: some password managers, including Bitwarden, don’t yet.', 'Create new passkey');
    const { prf, payload } = await createPasskey(opts, opts.existing);
    return await api('/api/passkey/add/verify', { method: 'POST', body: { ...payload, proof, wrappedRoot: await seal(await kekFromPrf(prf), raw) } });
  } finally { raw.fill(0); }
}

// Add an account key (from a password or passkeys), or replace the current one.
async function setAccountKey(methods) {
  const { proof, raw } = await confirmOwner(methods.accountKey ? 'Confirm it’s you before replacing your account key.' : 'Unlock your ID to make its account key.');
  try { await switchToAccountKey(raw, proof, Boolean(methods.password), Boolean(methods.accountKey)); }
  finally { raw.fill(0); }
}

async function deleteId() {
  const { proof, raw } = await confirmOwner('To delete your ID, confirm it’s you. This can’t be undone.', { needRoot: false });
  raw?.fill(0);
  return api('/api/id/delete', { method: 'POST', body: { proof } });
}

// Send the signed-in browser back to the app with a token and that app's key, encrypted to the app page.
async function handoff({ app, nonce, epk }) {
  const { token, origin } = await api('/api/authorize', { method: 'POST', body: { app, nonce } });
  const [x, y] = epk.split('.');
  const peer = await subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x, y, ext: true }, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const mine = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const shared = await subtle.deriveBits({ name: 'ECDH', public: peer }, mine.privateKey, 256);
  const wrapKey = await hkdfAes(new Uint8Array(shared), nonce, `6j0/v1/handoff/${app}`);
  const appKey = new Uint8Array(await appKeyBits(app));
  const key = await seal(wrapKey, appKey);
  appKey.fill(0);
  const pub = await subtle.exportKey('jwk', mine.publicKey);
  const frag = new URLSearchParams({ id_token: token, epk: `${pub.x}.${pub.y}`, key, state: nonce });
  location.replace(`${origin}/#${frag}`);
}

// ---------- UI ----------
const app = document.getElementById('app');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const hostOf = (origin) => { try { return new URL(origin).host; } catch { return origin; } };
// "a", "a and b", "a, b, and c"
const listOf = (xs) => xs.length < 3 ? xs.join(' and ') : `${xs.slice(0, -1).join(', ')}, and ${xs.at(-1)}`;
// Apps link here as /#delete to send people straight to "Delete your ID" (after signing in, if need be), and as
// /#save to save an unsaved ID's key (the token's saved claim is false).
const WANT_DELETE = location.hash === '#delete';
const WANT_SAVE = location.hash === '#save';

// Shown up front when the browser says it can't do PRF, and after a passkey turns out not to (the browser can't tell
// in advance when a password-manager extension or app takes over the passkey prompt).
const PRF_ADVICE = `6j0.org encrypts each app's data with a key that only your passkey can make, using a passkey
  feature called <b>PRF</b>. This browser or passkey manager doesn't support it. <b>Some password managers, including
  Bitwarden, don't support it yet.</b><br><br>
  Passkeys that do: a <b>security key</b> (YubiKey 5, Nitrokey 3, SoloKey 2 and similar), <b>Google Password
  Manager</b> (Chrome, Android) and <b>iCloud Keychain</b> (Safari on macOS/iOS 18 or newer).<br><br>
  You can still sign in with your <b>account key</b>, which any password manager can store.`;

// Put an error in an .error element: the full PRF advice for PrfUnsupportedError, plain text otherwise.
function showError(el, e) {
  if (e instanceof PrfUnsupportedError) el.innerHTML = `<b>${esc(e.message)}</b><div class="notice warn">${PRF_ADVICE}</div>`;
  else el.textContent = errorText(e);
}

function errorText(e) {
  if (e instanceof PrfUnsupportedError) return e.message;
  if (e?.name === 'NotAllowedError') return 'Passkey request was cancelled or timed out.';
  if (e?.name === 'InvalidStateError') return 'That device already has a passkey for this ID.';
  return e?.message || 'Something went wrong';
}

// "Tap to continue" between passkey prompts (Safari allows only one prompt per tap). Rejects if dismissed.
function nextStep(message, button = 'Continue') {
  return new Promise((resolve, reject) => {
    const sheet = document.createElement('div');
    sheet.className = 'sheet';
    sheet.innerHTML = `<div class="panel stack" role="dialog" aria-live="polite">
      <h2>One more step</h2><p class="note">${esc(message)}</p>
      <div class="two"><button type="button" class="btn ghost" data-act="cancel">Cancel</button>
        <button type="button" class="btn" data-act="go">${esc(button)}</button></div></div>`;
    document.body.appendChild(sheet);
    sheet.querySelector('[data-act=go]').onclick = () => { sheet.remove(); resolve(); };
    sheet.querySelector('[data-act=cancel]').onclick = () => { sheet.remove(); reject(Object.assign(new Error('Cancelled'), { name: 'NotAllowedError' })); };
    sheet.querySelector('[data-act=go]').focus();
  });
}

// A dialog with a form. onSubmit(form) runs on submit: its result resolves the promise and closes the dialog, and
// an error is shown in the dialog so the person can fix it and try again. Cancel rejects like a cancelled passkey.
function formSheet(title, message, fieldsHtml, submitLabel, onSubmit, { cancelLabel = 'Cancel' } = {}) {
  return new Promise((resolve, reject) => {
    const sheet = document.createElement('div');
    sheet.className = 'sheet';
    sheet.innerHTML = `<form class="panel stack" role="dialog" aria-label="${esc(title)}">
      <h2>${esc(title)}</h2>${message ? `<p class="note">${esc(message)}</p>` : ''}${fieldsHtml}
      <div class="error" role="alert"></div>
      <div class="two"><button type="button" class="btn ghost" data-act="cancel">${esc(cancelLabel)}</button>
        <button class="btn">${esc(submitLabel)}</button></div></form>`;
    document.body.appendChild(sheet);
    const form = sheet.querySelector('form'), err = sheet.querySelector('.error'), go = sheet.querySelector('button:not([type])');
    form.onsubmit = async (e) => {
      e.preventDefault();
      err.textContent = ''; go.disabled = true; go.textContent = 'Working…';
      try { const r = await onSubmit(form); sheet.remove(); resolve(r); }
      catch (e) { if (e?.name === 'NotAllowedError') { sheet.remove(); reject(e); } else showError(err, e); }
      finally { go.disabled = false; go.textContent = submitLabel; }
    };
    sheet.querySelector('[data-act=cancel]').onclick = () => { sheet.remove(); reject(Object.assign(new Error('Cancelled'), { name: 'NotAllowedError' })); };
    (form.querySelector('input:not([type=hidden]):not([readonly]):not(.pm-only)') || go).focus();
  });
}

// Pick one of [[value, label], ...]. Cancel rejects like a cancelled passkey.
function choose(title, message, options) {
  return new Promise((resolve, reject) => {
    const sheet = document.createElement('div');
    sheet.className = 'sheet';
    sheet.innerHTML = `<div class="panel stack" role="dialog" aria-label="${esc(title)}">
      <h2>${esc(title)}</h2><p class="note">${esc(message)}</p>
      ${options.map(([v, label]) => `<button type="button" class="btn" data-pick="${esc(v)}">${esc(label)}</button>`).join('')}
      <button type="button" class="btn ghost" data-act="cancel">Cancel</button></div>`;
    document.body.appendChild(sheet);
    sheet.querySelectorAll('[data-pick]').forEach(b => b.onclick = () => { sheet.remove(); resolve(b.dataset.pick); });
    sheet.querySelector('[data-act=cancel]').onclick = () => { sheet.remove(); reject(Object.assign(new Error('Cancelled'), { name: 'NotAllowedError' })); };
    sheet.querySelector('[data-pick]').focus();
  });
}

// Shown above every button that runs Argon2id (passwordKeys), which can take many seconds on slow devices.
const SLOW_KEYS_NOTE = `<div class="notice warn">This can take a while (up to a minute on slower devices) because this
  page is generating the keys that secure your ID. Keep this page open.</div>`;

// Ask for an existing password; resolves with check(password). The username field helps password managers.
function askPassword(title, message, name, check) {
  return formSheet(title, message, `
    <input type="hidden" name="username" autocomplete="username" value="${esc(name)}">
    <label class="field">Password<input type="password" name="password" autocomplete="current-password" required></label>
    ${SLOW_KEYS_NOTE}`,
    'Continue', (form) => check(form.password.value));
}

// The account key field, filled in by password managers under AK_USERNAME. The username field is visually hidden
// rather than display:none, which some password managers skip.
const accountKeyFields = (newKey = '') => `
  <input class="pm-only" type="text" name="username" autocomplete="username" value="${esc(AK_USERNAME)}" tabindex="-1" aria-hidden="true">
  ${newKey
    ? `<input class="pm-only" type="password" name="password" autocomplete="new-password" value="${esc(newKey)}" tabindex="-1" aria-hidden="true">`
    : `<label class="field">Account key<input type="password" name="password" autocomplete="current-password" autocapitalize="characters"
        spellcheck="false" placeholder="6J0-XXXX-XXXX-…" required></label>`}`;

// Ask for the account key; resolves with check(input).
function askAccountKey(title, message, check) {
  return formSheet(title, message, accountKeyFields(), 'Continue', (form) => check(form.password.value));
}

// Show a new account key, have the person save it (password manager, file, or paper) and type its last 4 characters
// back, then resolve with save(form). Password managers offer to save it when the form is submitted.
function showNewAccountKey(key, title, message, save, { hasPassword = false, cancelLabel = 'Cancel' } = {}) {
  const last = key.slice(-4);
  const done = formSheet(title, message, `
    ${accountKeyFields(key)}
    <output class="akey" aria-label="Your account key">${esc(key)}</output>
    <button type="button" class="btn ghost small" data-act="download">Save as a file</button>
    <div class="notice warn"><b>Save it now, in a password manager or somewhere only you can get to.</b> It’s the only
      way into your ID${PASSKEYS_ENABLED ? ' unless you add a passkey' : ''}, and nobody can reset it. Anyone who has it can sign in as you, so
      never type it anywhere but this page, and never give it to anyone.</div>
    <label class="field">Type the last 4 characters of your saved key, to check you have it
      <input name="confirm" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="4" required></label>
    ${hasPassword ? `<label class="check"><input type="checkbox" name="removePassword" checked>
      Remove my old username and password. They’re easier to guess than an account key.</label>` : ''}`,
    'I’ve saved it', async (form) => {
      if (form.confirm.value.trim().toUpperCase() !== last) throw new AccountKeyError('Those aren’t the last 4 characters of your account key. Check where you saved it.');
      return save(form);
    }, { cancelLabel });
  const sheet = document.body.lastElementChild;
  sheet.querySelector('[data-act=download]').onclick = () => {
    const text = `6j0.org account key\n\n${key}\n\nCreated ${new Date().toISOString().slice(0, 10)}. This key signs in to your 6j0.org ID: \
anyone who has it can sign in as you. Keep it somewhere only you can get to, and only ever enter it at ${location.origin}.\n`;
    const a = Object.assign(document.createElement('a'), { href: URL.createObjectURL(new Blob([text], { type: 'text/plain' })), download: '6j0-account-key.txt' });
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };
  return done;
}

// At password sign-in, pop up a warning saying what it found as soon as someone types (or autofills) personal info
// into the username, and block submitting it. `skip(value)` true means don't check: a valid username could belong to
// someone, since usernames picked before the rule still work.
function wireNoPii(input, skip) {
  let was = '';
  input.addEventListener('input', () => {
    const problem = skip(input.value) ? '' : usernamePii(input.value);
    input.setCustomValidity(problem);
    if (problem && !was) input.reportValidity();
    was = problem;
  });
}

// Keep the form's button disabled until its account key field holds a valid key (right length, no typo), so a
// mistyped key never reaches the server. A full-length key with a typo says so in err. parseAccountKey is async, so
// a result is used only if the field hasn't changed while it ran.
function wireAccountKeyCheck(form, err) {
  const go = form.querySelector('button'), field = form.password;
  let shown = '';
  const check = async () => {
    const value = field.value;
    let problem = null;
    try { await parseAccountKey(value); } catch (e) { problem = e; }
    if (value !== field.value || form.dataset.busy) return;
    go.disabled = Boolean(problem);
    // Only a typo is worth saying while typing: an incomplete key is just not finished yet.
    const typo = problem && value.replace(/[^0-9a-z]/gi, '').length >= AK_BODY + 2 ? problem.message : '';
    if (typo) err.textContent = typo;
    else if (shown && err.textContent === shown) err.textContent = '';
    shown = typo;
  };
  form.addEventListener('input', check);
  // Password managers don't always send an input event when they autofill.
  form.addEventListener('change', check);
  form.addEventListener('focusin', check);
  check();
}

function readRequest(apps) {
  if (location.pathname !== '/authorize') return null;
  const p = new URLSearchParams(location.search);
  const req = { app: p.get('app') || '', nonce: p.get('nonce') || '', epk: p.get('epk') || '' };
  if (!Object.hasOwn(apps, req.app)) return { error: `"${req.app}" isn't a 6j0.org app.` };
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(req.nonce) || !/^[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}$/.test(req.epk))
    return { error: 'This sign-in link is incomplete. Go back to the app and try again.' };
  return { ...req, origin: apps[req.app] };
}

// support: what the browser says about PRF (prfSupport). Passkey sign-in is hidden when it says no (or passkeys are off). lost: this
// browser had an unsaved ID that it can't get back in to.
function viewSignIn(request, support, { lost = false } = {}) {
  const to = request && !request.error ? ` Sign in to continue to <b>${esc(hostOf(request.origin))}</b>.` : '';
  app.innerHTML = `
    <h1 class="logo" aria-label="6j0.org"><span>6j0.</span><span class="flip" aria-hidden="true">6jo</span></h1>
    <p class="lead">One anonymous ID for every 6j0.org app.${to}</p>
    ${lost ? `<div class="notice warn"><b>The ID this browser started is gone.</b> Its account key was never saved,
      and this browser no longer has it (its data was cleared, or the ID went unused and was deleted). Nobody
      can get it back. Start again, and save your account key this time.</div>` : ''}
    <form class="stack" id="akSignIn">
      ${accountKeyFields()}
      <div class="error" role="alert" id="akErr"></div>
      <button class="btn" disabled>Sign in</button>
    </form>
    <details>
      <summary>Sign in with a username and password</summary>
      <form class="stack" id="pwSignIn">
        <p class="note">For older IDs. After signing in, you’ll be asked to switch to an account key.</p>
        <label class="field">Username<input name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required></label>
        <label class="field">Password<input type="password" name="password" autocomplete="current-password" required></label>
        <div class="error" role="alert" id="pwErr"></div>
        ${SLOW_KEYS_NOTE}
        <button class="btn">Sign in with password</button>
      </form>
    </details>
    ${!PASSKEYS_ENABLED || support === false ? '' : `<div class="or">or</div>
      <button class="btn ghost" data-act="signin">Sign in with a passkey</button>
      <div class="error" role="alert" id="passkeyErr"></div>`}
    <div class="or">or</div>
    <button class="btn ghost" data-act="create">Create an ID</button>
    <div class="or">or</div>
    <button class="btn ghost" data-act="start">Just look around (temporary ID, save it later)</button>`;
  const errs = [...app.querySelectorAll('.error')];
  // Run a sign-in; errors go in `err`. A cancelled dialog or passkey prompt shows nothing, except for the passkey
  // button itself, where "cancelled or timed out" is worth saying.
  const run = (err, fn) => async () => {
    errs.forEach(el => { el.textContent = ''; });
    try { await fn(); await afterSignIn(request); } catch (e) { if (e?.name !== 'NotAllowedError' || err.id === 'passkeyErr') showError(err, e); }
  };
  // While it runs, the button is disabled and form.dataset.busy is set. After, an input event re-runs any check
  // that decides whether the button is enabled.
  const busy = (form, label, fn) => (e) => {
    e.preventDefault();
    const go = form.querySelector('button');
    if (go.disabled) return;
    go.disabled = true; go.textContent = 'Signing in…'; form.dataset.busy = '1';
    fn().finally(() => {
      go.disabled = false; go.textContent = label; delete form.dataset.busy;
      form.dispatchEvent(new Event('input'));
    });
  };
  app.querySelector('[data-act=signin]')?.addEventListener('click', run(app.querySelector('#passkeyErr'), signIn));
  app.querySelector('[data-act=create]').onclick = run(app.querySelector('#akErr'), createWithAccountKey);
  app.querySelector('[data-act=start]').onclick = run(app.querySelector('#akErr'), createUnsaved);
  const ak = app.querySelector('#akSignIn');
  ak.onsubmit = busy(ak, 'Sign in', run(app.querySelector('#akErr'), () => signInWithAccountKey(ak.password.value)));
  wireAccountKeyCheck(ak, app.querySelector('#akErr'));
  const pw = app.querySelector('#pwSignIn');
  wireNoPii(pw.username, (v) => USERNAME_RE.test(v.trim()));
  pw.onsubmit = busy(pw, 'Sign in with password', run(app.querySelector('#pwErr'), () => signInWithPassword(pw.username.value.trim().toLowerCase(), pw.password.value)));
}

async function viewManage(me, apps, notice = '') {
  const m = await api('/api/methods');
  const { accountKey: ak, password: pw, passkeys } = m;
  const unsaved = me.saved ? null : await loadUnsaved();
  const fmt = (iso) => iso ? new Date(iso.replace(' ', 'T') + 'Z').toLocaleDateString() : 'never';
  const canAddPasskey = PASSKEYS_ENABLED && (ak || pw) && me.saved && prfSupported !== false;
  // The one thing to do next, if any: save an unsaved ID, then off passwords, then a fallback for passkeys, then
  // (optionally) a passkey.
  const next = !me.saved
    ? `<div class="notice warn"><b>You haven’t saved your ID.</b> This ID lives only in this browser. If you
        clear its data or lose this device, you lose it, and everything in every 6j0.org app, for good.${me.unsavedTtlDays
        ? ` Unsaved IDs that go unused for ${me.unsavedTtlDays} days are deleted.` : ''}</div>
       ${unsaved?.guid === me.guid ? '<button class="btn" data-act="save">Save my account key</button>'
        : '<p class="note">This browser doesn’t have its account key. Save it from the browser where you started.</p>'}`
    : pw && !ak
    ? `<div class="notice warn"><b>Usernames and passwords are going away.</b> Switch to an account key: it can’t be
        guessed, and there’s no username to remember. Your ID and data stay the same.</div>
       <button class="btn" data-act="setak">Switch to an account key</button>`
    : !ak && !pw
    ? `<div class="notice warn"><b>Add an account key.</b> Some passkeys stop being able to unlock your data when you
        change devices or password managers. An account key keeps you from being locked out.</div>
       <button class="btn" data-act="setak">Add an account key</button>`
    : pw
    ? `<div class="notice">You have an account key now, so you can remove your old username and password.</div>`
    : !passkeys.length && canAddPasskey
    ? `<div class="notice">Add a passkey to sign in with one tap. Keep your account key as a backup.</div>`
    : '';
  app.innerHTML = `
    <h1 class="logo" aria-label="6j0.org"><span>6j0.</span><span class="flip" aria-hidden="true">6jo</span></h1>
    <p class="lead">Signed in as anonymous ID <code>${esc(me.guid.slice(0, 8))}</code>.</p>
    ${notice ? `<div class="notice">${esc(notice)}</div>` : ''}
    ${next}
    <h2>Apps</h2>
    <div class="list">${Object.entries(apps).map(([name, origin]) =>
      `<a class="row" href="${esc(origin)}/">${esc(name)}<span class="sub">${esc(hostOf(origin))}</span></a>`).join('') || '<p class="note">No apps are configured.</p>'}</div>
    <h2>Ways to sign in</h2>
    <div class="list">
      ${ak ? `<div class="row"><span>Account key${me.saved ? '' : ' <span class="tag">not saved</span>'}</span>
        <span class="sub">added ${fmt(ak.created_at)} · last used ${fmt(ak.last_used_at)}</span>
        ${me.saved ? '<button class="btn ghost small" data-act="setak">Replace</button>' : ''}</div>` : ''}
      ${passkeys.map((p, i) => `<div class="row"><span>Passkey ${i + 1}</span>
        <span class="sub">added ${fmt(p.created_at)} · last used ${fmt(p.last_used_at)}</span>
        ${ak || pw || passkeys.length > 1 ? `<button class="btn danger small" data-rm="${p.id}" aria-label="Remove passkey ${i + 1}">Remove</button>` : ''}</div>`).join('')}
      ${pw ? `<div class="row"><span>Username and password <span class="tag">going away</span></span>
        <span class="sub">username <b>${esc(pw.username)}</b> · last used ${fmt(pw.last_used_at)}</span>
        ${ak ? `<button class="btn danger small" data-act="rmpw" aria-label="Remove username and password">Remove</button>` : ''}</div>` : ''}
    </div>
    ${canAddPasskey ? `<button class="btn ghost" data-act="add">${passkeys.length ? 'Add another passkey' : 'Add a passkey'}</button>` : ''}
    <p class="note">${PASSKEYS_ENABLED ? 'Your account key is your backup: keep it even if you use a passkey.' : 'Keep your account key in a password manager.'} If someone else might have
      seen it, replace it.</p>
    <div class="error" role="alert"></div>
    <button class="btn danger" data-act="logout">Sign out of 6j0.org</button>
    <p class="note">Signing out here stops apps from signing you in automatically. Apps you're already signed in to stay signed in until you sign out of them.</p>
    <h2 id="delete">Delete your ID</h2>
    <div class="notice warn"><b>Deleting your ID deletes everything you have in every 6j0.org app</b>${Object.keys(apps).length
      ? ` (${esc(listOf(Object.entries(apps).map(([name, origin]) => `${name} at ${hostOf(origin)}`)))})` : ''}.
      Each app is told to erase your data right away. There's no recovery: every way you
      have to sign in stops working, and nobody, including the developers, can bring anything back.</div>
    <div class="stack" id="deleteBox">
      <p class="note">To confirm, you'll prove it's you again.</p>
      <div class="error" role="alert"></div>
      <button class="btn danger" data-act="delete">Delete my ID</button>
    </div>`;
  const err = app.querySelector('.error');
  const act = (fn, done) => async () => {
    err.textContent = '';
    try { await fn(); await viewManage(me, apps, done); } catch (e) { if (e?.name !== 'NotAllowedError' || !e.message.startsWith('Cancelled')) showError(err, e); }
  };
  app.querySelector('[data-act=add]')?.addEventListener('click', act(addPasskey, 'Passkey added.'));
  const save = app.querySelector('[data-act=save]');
  const saveIt = act(async () => { await saveId(unsaved); me = await api('/api/me'); },
    `ID saved. Sign in with your account key on any device${PASSKEYS_ENABLED ? ', and add a passkey for one-tap sign-in' : ''}.`);
  save?.addEventListener('click', saveIt);
  app.querySelectorAll('[data-act=setak]').forEach(b => b.onclick = act(() => setAccountKey(m),
    ak ? 'Account key replaced. The old one no longer works.' : 'Account key added. Sign in with it from now on.'));
  app.querySelector('[data-act=rmpw]')?.addEventListener('click', () => {
    if (confirm("Remove your username and password? You'll sign in with your account key instead.")) act(() => api('/api/password', { method: 'DELETE' }), 'Username and password removed.')();
  });
  app.querySelectorAll('[data-rm]').forEach(b => b.onclick = () => {
    if (confirm("Remove this passkey? You won't be able to sign in with it anymore.")) act(() => api(`/api/passkeys/${b.dataset.rm}`, { method: 'DELETE' }))();
  });
  const delBox = app.querySelector('#deleteBox'), go = delBox.querySelector('[data-act=delete]');
  go.onclick = async () => {
    const dErr = delBox.querySelector('.error');
    dErr.textContent = '';
    // An unsaved ID confirms with the key stored here, without a prompt, so ask first.
    if (!me.saved && !confirm('Delete this ID, and everything in it in every 6j0.org app? This can’t be undone.')) return;
    go.disabled = true; go.textContent = 'Deleting…';
    try {
      await deleteId();
      await clearRoot();
      await clearUnsaved();
      viewMessage('ID deleted', 'Your ID is gone, and every 6j0.org app has been told to erase your data. If an app is down right now, it gets the message when it\'s back.');
    } catch (e) {
      if (e?.name !== 'NotAllowedError') showError(dErr, e);
      go.disabled = false; go.textContent = 'Delete my ID';
    }
  };
  if (WANT_DELETE && !viewManage.scrolled) { viewManage.scrolled = true; app.querySelector('#delete').scrollIntoView(); go.focus(); }
  if (WANT_SAVE && save && !viewManage.saveOpened) { viewManage.saveOpened = true; saveIt(); }
  app.querySelector('[data-act=logout]').onclick = async () => {
    // Signing out forgets the stored account key, the only way back in to an unsaved ID.
    if (!me.saved && !confirm('You haven’t saved your account key. If you sign out, you lose this ID and everything in every 6j0.org app, for good. Sign out anyway?')) return;
    try { await api('/api/logout', { method: 'POST' }); } catch {}
    await clearRoot();
    await clearUnsaved();
    await boot();
  };
}

function viewMessage(title, text) {
  app.innerHTML = `<h1 class="logo" aria-label="6j0.org"><span>6j0.</span><span class="flip" aria-hidden="true">6jo</span></h1><h2>${esc(title)}</h2><p class="lead">${esc(text)}</p><a class="btn ghost" href="/">Manage your ID</a>`;
}

let appsCache = {};
let prfSupported = null; // what the browser says about PRF: true, false, or null (can't tell)
async function afterSignIn(request) {
  const me = await api('/api/me');
  // Saved somewhere else (the key was typed in to sign in): the copy here isn't needed any more.
  if (me.saved && (await loadUnsaved())?.guid === me.guid) await clearUnsaved();
  if (request && !request.error) {
    viewMessage('Signing you in…', `Taking you back to ${hostOf(request.origin)}.`);
    return handoff(request);
  }
  history.replaceState(null, '', '/');
  return viewManage(me, appsCache);
}

async function boot() {
  [appsCache, prfSupported] = await Promise.all([api('/api/apps'), prfSupport()]);
  const request = readRequest(appsCache);
  if (request?.error) return viewMessage("Can't sign in", request.error);
  let me = null;
  try { me = await api('/api/me'); } catch {}
  // Signed in here and this browser still holds the root secret: no passkey prompt needed.
  if (me && await loadRoot(me.guid)) return afterSignIn(request);
  // An unsaved ID started in this browser: sign back in with its stored key (the session ran out, or the
  // root secret went missing). If the server doesn't know the key any more, the ID was deleted.
  const unsaved = await loadUnsaved();
  if (unsaved) {
    try {
      await signInWithAccountKey(unsaved.key, { stored: true });
      return afterSignIn(request);
    } catch (e) {
      // 401: the server doesn't know the key. AccountKeyError: what's stored isn't a valid key at all.
      if (e?.status !== 401 && !(e instanceof AccountKeyError)) throw e;
      await clearUnsaved();
      return viewSignIn(request, prfSupported, { lost: true });
    }
  }
  // Signed in to an unsaved ID, but this browser lost both its root secret and its key.
  viewSignIn(request, prfSupported, { lost: Boolean(me && !me.saved) });
}

boot().catch(e => viewMessage('Something went wrong', errorText(e)));
