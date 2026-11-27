# 6j0.org identity

One anonymous identity, one sign-in, for every 6j0.org app, and a separate encryption key for each app.

Apps send people here to sign in (`id.6j0.org/authorize`). This service runs the passkey (or password) sign-in and sends the browser back
to the app with:

- a **signed token** (an Ed25519 JWT with `aud` set to the app's name) that the app's server checks against
  `/.well-known/jwks.json`, and
- that **app's own encryption key**, encrypted to a one-time key the app's page made, in the URL fragment (browsers
  don't send the fragment to any server).

**Passkeys are turned off in the page for now** (`PASSKEYS_ENABLED` in `public/id.js`), because PRF doesn't work
reliably yet: people sign in and create identities with a username and password only. Existing passkeys still show on
the manage page, where they can be removed or used to confirm it's you, and the server's passkey routes are unchanged.

Usernames can't contain personal info: email addresses (including spelled-out ones like `me-at-gmail-dot-com`),
phone numbers, handles, card, bank, or Social Security numbers, or street addresses, as found by
[eat-the-pii](#eat-the-pii) in `public/pii.js`. The page pops up a warning saying what it found as soon as one is
typed or autofilled, and the server rejects them. This applies only when a username is chosen or changed, never at
sign-in, so usernames picked before the rule (or before eat-the-pii learns a new pattern) keep working.

Identities are a random GUID plus one or more passkeys and/or one username + password. No name or email. The
password is a fallback for passkey managers that can't do PRF (see below); usernames are private, used only to sign
in, and never given to apps.

## Why a separate service

Passkeys belong to an RP ID (relying party ID, the domain they're registered to). If every app shared the RP ID
`6j0.org`, any `*.6j0.org` page, including one with an XSS bug, could use the passkey and its PRF output to sign in
anywhere and rebuild every app's encryption key. Here the passkeys belong to `id.6j0.org` only, and this page gives
each app nothing but its own key. A bug in one app exposes that app, not the others.

## Run

Needs Node ≥ 24 (uses the built-in `node:sqlite`). Run `npm ci` first. See [Third-party code](#third-party-code).

```sh
APPS=bored=http://127.0.0.1:3000 npm start   # http://localhost:4000
```

Passkeys need a **secure context** (`http://localhost` counts) and a browser + passkey manager that supports the
WebAuthn **PRF** extension: e.g. a security key (YubiKey 5 etc.), Google Password Manager (Chrome, Android) or
iCloud Keychain (Safari on macOS/iOS 18+). Some password managers, including Bitwarden, don't support PRF yet.

Env vars:

| Var | Default | |
|---|---|---|
| `PORT` | `4000` | |
| `DB_PATH` | `./data.sqlite` | Identities, passkey public keys, password hashes, wrapped root secrets, sessions, and deletion notices not yet delivered. |
| `SIGNING_KEY_PATH` | `signing-key.pem` next to `DB_PATH` | Ed25519 token signing key, generated on first start. |
| `ORIGIN` | from `Host` | e.g. `https://id.6j0.org`. Required in production: passkeys are bound to it, and `https:` turns on `Secure` cookies. |
| `RP_ID` | `ORIGIN` hostname | Leave it alone. Setting it to the parent domain defeats the point (see above). |
| `TRUST_PROXY` | unset | Set to `1` behind a reverse proxy, so password rate limits use `X-Forwarded-For` instead of the proxy's address. |
| `APPS` | none | Comma-separated `name=origin` list of apps allowed to sign in, e.g. `bored=https://bored.6j0.org,chorechart=https://chorechart.6j0.org`. The browser is only ever sent back to these origins. |

**Never rename or reuse an app name.** It's the token audience and goes into the app's key derivation, so renaming
one changes that app's key and makes everyone's data in it unreadable. Changing `ORIGIN` orphans every passkey.

This is a prototype, so there are no database migrations.

## Adding sign-in to an app

1. Add `name=https://app.6j0.org` to `APPS` here.
2. In the app's page, to sign in: make an ephemeral ECDH P-256 key pair and a random nonce (16–64 base64url chars),
   keep both (IndexedDB can hold the non-extractable private key), and go to
   `ID_ORIGIN/authorize?app=<name>&nonce=<nonce>&epk=<x>.<y>` (the public key's JWK `x` and `y`).
3. The browser comes back to `https://app.6j0.org/#id_token=…&epk=<x>.<y>&key=<iv>.<ciphertext>&state=<nonce>`.
   In the page: clear the fragment, check `state` against the stored nonce, then
   `ECDH(your private, epk) → HKDF-SHA-256(salt = nonce, info = "6j0/v1/handoff/<name>") → AES-256-GCM` decrypts
   `key` into the 32-byte app key. Derive the app's own key-encryption key from it, and use that to wrap the app's
   data key.
4. Send `id_token` and the nonce to the app's server. It verifies the Ed25519 signature (keys from
   `/.well-known/jwks.json`, by `kid`), `iss` = `ID_ORIGIN`, `aud` = `<name>`, `exp`, `nonce`, and that it hasn't
   seen the `jti` before. `sub` is the identity's stable ID. Keep it server-side and give the account its own
   public ID, so people can't link accounts across apps.

5. Handle deleted identities: accept `POST /api/id/deleted` with JSON `{ token }`, without a session. Verify the
   token the same way, except that it has no `nonce` and must carry `events: { "6j0/v1/identity-deleted": {} }`
   (and a sign-in token must not have `events`, so neither can stand in for the other). Then erase the account
   linked to `sub` and answer 2xx, also when there's no such account. See [Deleting an identity](#deleting-an-identity).

The bored repo is the reference implementation: `idtoken.js` (server), `finishIdSignIn` in `public/secure.js`, and
`/api/id/deleted` in `server.js`.

## Deleting an identity

At the bottom of the page, "Delete your identity" lists every app in `APPS` and says that deleting the identity
deletes the person's accounts in all of them. To confirm, they sign in again with a passkey or their password: a
session alone can't delete an identity. Apps can link to `/#delete` to go straight there, after sign-in if needed.

`POST /api/identity/delete` takes a passkey assertion (against a challenge from `POST /api/identity/delete/options`)
or the password's auth key, then deletes the identity, with its passkeys, password, and sessions, and queues a notice for
each app in `deletion_notices`. The server then POSTs a signed token to each app's `/api/id/deleted` (see step 5
above), right away and then every minute for whatever's due, backing off from a minute up to 12 hours between tries.
A notice is removed when the app answers 2xx, or after 30 days, when the server logs the app and identity GUID so the
app's operator can erase the account by hand. Until then, `deletion_notices` is the only place the GUID stays. Apps
added to `APPS` later aren't told, since they never had the account, and an app taken out of `APPS` is skipped.

## Third-party code

The page loads no third-party code except the libraries below, all served from this origin. They're npm
dependencies pinned exactly in `package.json`, and `package-lock.json` holds their integrity hashes. The Docker build
installs them with `npm ci`, and `server.js` serves the files the page needs from `node_modules` under `/lib/`. The
CSP allows `script-src 'self'` plus the one inline script, the import map in `public/index.html`, by its hash, which
`server.js` works out from the file at startup.

### eat-the-pii

**[@devopscoop/eat-the-pii](https://gitlab.com/devopscoop/eat-the-pii)** (MIT), for personal info in usernames
(`public/pii.js`, shared by the page and the server). It isn't on the npm registry, so `package.json` points at its
git repository by tag. It needs **[libphonenumber-js](https://www.npmjs.com/package/libphonenumber-js)** (MIT) for
phone numbers: the page gets that package's one-file bundle (`/lib/libphonenumber-min.js`) through the small
wrapper `public/libphonenumber.js`, and the import map points both package names at those files.

### @noble/hashes

**[@noble/hashes](https://github.com/paulmillr/noble-hashes) 2.4.0** (MIT, npm dependency), for Argon2id, which
WebCrypto doesn't have. `server.js` serves six of its files (`argon2.js` and what it imports) from `node_modules` at
`/lib/noble-hashes/`, so the page needs no `wasm-unsafe-eval`.

- Integrity in `package-lock.json`: `sha512-X5XaVWZIBCT7HHZGm5I7ZQXDwLG+bGXuSrMQAW+7Zvl87h1kmc1ZB1VSRJcpUfoUrGQp4Fkoxm5kZ+Ms+aW+eA==`
  (matches the npm registry).
- noble's Cure53 audit (2022) did **not** cover Argon2. Before adopting it, its output was checked against Node's
  built-in (OpenSSL) `crypto.argon2Sync` for several passwords and costs, including the one used here.
- To update: bump the pinned version, diff the six files against the old version, re-run that comparison, and check
  that `NOBLE_FILES` in `server.js` still lists everything `argon2.js` imports.

## How it works

| Piece | Where |
|---|---|
| Root secret: random 32 bytes per identity, wrapped under `HKDF(PRF output)` for each passkey. The server stores only the wrapped copies. | `public/id.js` |
| After sign-in, the root secret stays in IndexedDB as a non-extractable key, so apps sign in without another passkey prompt until you sign out here. | `public/id.js` |
| App key: `HKDF(root, salt "6j0-id", info "6j0/v1/app/<name>")`. | `public/id.js` |
| Password fallback: the page runs `Argon2id(password, random salt, m=64 MiB, t=3, p=1)` and splits it with HKDF into an auth key (sent to sign in; the server stores `scrypt(auth key)`) and a key that wraps the root secret like a passkey's (never leaves the browser). The password itself is never sent. The cost is stored per password, and the server rejects anything below the current one. Anyone with the database can still guess weak passwords offline, so the page requires 12+ characters, rejects obvious ones, and offers a generated one. | `public/id.js`, `server.js` |
| Unknown usernames get a stable fake salt from `/api/password/prelogin`, and the same "Wrong username or password" (after the same scrypt work) as wrong passwords, so usernames can't be probed that way. Registration does say when a username is taken. | `server.js` |
| Tokens: EdDSA JWT, 2-minute lifetime, `{iss, sub, aud, nonce, iat, exp, jti}`. Deletion notices are the same without `nonce`, plus `events: {"6j0/v1/identity-deleted": {}}`. | `tokens.js`, `server.js` |
| Passkey verification (`node:crypto` only). | `webauthn.js` (shared with bored) |

## TODO

- [ ] **P0: Rate limiting** on passkey identity creation and sign-in. Password routes have basic in-memory limits
  (per IP, and 10 sign-in attempts per username per 15 minutes); behind a proxy, set `TRUST_PROXY=1`. A per-username
  limit also lets anyone lock a username out for 15 minutes.
- [ ] **P1: A signed-in session can add a passkey or a password** without re-proving it's the owner to the server.
  It can't decrypt anything (that needs the root secret), but it gains a lasting way in. Consider requiring a fresh
  passkey or password check. Changing a password and deleting the identity already require one.
- [ ] **P2: Password KDF cost.** Argon2id in plain JS is about 5× slower than native, so attackers guessing offline
  have that much of an edge. Revisit `KDF` (both `server.js` and `public/id.js`) as devices get faster; to upgrade
  existing passwords, re-wrap with the new cost after a successful sign-in.
- [ ] **P0: Back up the volume.** Losing the database loses every identity, and with it every app's encrypted data.
  Losing the signing key just means apps re-fetch the new one.
- [ ] **P1: This page can derive every app's key** for whoever signs in, so a compromised id.6j0.org (or its
  deployment) is a compromise of every app. Keep it minimal: no third-party code, strict CSP, separate deployment.
- [ ] **P1: Session lifetime and revocation.** Identity sessions last 30 days, with no "sign out everywhere".
  Session tokens are stored unhashed.
- [ ] **P1: Signing out here doesn't sign you out of apps** that already have their own session.
- [ ] **P2: Passkey challenges live in process memory,** so run one replica.
- [ ] **P2: Removing a passkey doesn't rotate the root secret** (rotating it would change every app key).
- [ ] **P2: Recheck PRF support in password managers** (Bitwarden, KeePassXC). As of 2026-11-15 no free,
  open-source one ships it; details in the bored repo's `TODO.md`. Update `PRF_ADVICE` when that changes.
