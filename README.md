# 6j0.org identity

One anonymous identity, one sign-in, for every 6j0.org app, and a separate encryption key for each app.

Apps send people here to sign in (`id.6j0.org/authorize`). This service runs the sign-in (account key or passkey) and sends the browser back
to the app with:

- a **signed token** (an Ed25519 JWT with `aud` set to the app's name) that the app's server checks against
  `/.well-known/jwks.json`, and
- that **app's own encryption key**, encrypted to a one-time key the app's page made, in the URL fragment (browsers
  don't send the fragment to any server).

Identities are a random GUID plus an **account key**, optionally one or more **passkeys**, and, for older
identities, a **username + password** that's being retired. No name, email, or phone number. See
[Ways to sign in](#ways-to-sign-in-and-retiring-old-ones).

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
| `DB_PATH` | `./data.sqlite` | Identities, account key and password hashes, passkey public keys, wrapped root secrets, sessions, deletion notices not yet delivered, and anonymous daily counts. |
| `SIGNING_KEY_PATH` | `signing-key.pem` next to `DB_PATH` | Ed25519 token signing key, generated on first start. |
| `ORIGIN` | from `Host` | e.g. `https://id.6j0.org`. Required in production: passkeys are bound to it, and `https:` turns on `Secure` cookies. |
| `RP_ID` | `ORIGIN` hostname | Leave it alone. Setting it to the parent domain defeats the point (see above). |
| `TRUST_PROXY` | unset | Set to `1` behind a reverse proxy, so password rate limits use `X-Forwarded-For` instead of the proxy's address. |
| `UNSAVED_TTL_DAYS` | `90` | Unsaved identities (see [Just start](#just-start-unsaved-identities)) unused for this many days are deleted, and apps are told. `0` keeps them forever. Needs `ORIGIN`. |
| `APPS` | none | Comma-separated `name=origin` list of apps allowed to sign in, e.g. `bored=https://bored.6j0.org,chorechart=https://chorechart.6j0.org`. The browser is only ever sent back to these origins. |

**Never rename or reuse an app name.** It's the token audience and goes into the app's key derivation, so renaming
one changes that app's key and makes everyone's data in it unreadable. Changing `ORIGIN` orphans every passkey.

The database upgrades itself on start: `db.js` runs any migrations it hasn't yet, each once, in a transaction, and
records how many have run in `PRAGMA user_version`. The `CREATE TABLE` schema at the top of `db.js` is version 0 and
never changes; a new database starts there and runs every migration too. To change the schema, append a migration to
`MIGRATIONS`, and never edit one that has shipped. Back up the volume before deploying one.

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

   `saved: false` means the identity was made with [Just start](#just-start-unsaved-identities) and its account key
   hasn't been saved: it lives only in one browser. Show a warning that's hard to miss, something like "You haven't
   saved your account. If you clear this browser's data or lose this device, you lose everything here," with a link
   to `ID_ORIGIN/#save`. Run sign-in again at least weekly for these accounts (it's an instant redirect while the
   browser still has the identity), so the warning goes away once they save, and so the identity doesn't count as
   unused and get deleted (`UNSAVED_TTL_DAYS`). Tokens from before this claim existed don't have it; treat a missing
   `saved` as saved.

5. Handle deleted identities: accept `POST /api/id/deleted` with JSON `{ token }`, without a session. Verify the
   token the same way, except that it has no `nonce` and must carry `events: { "6j0/v1/identity-deleted": {} }`
   (and a sign-in token must not have `events`, so neither can stand in for the other). Then erase the account
   linked to `sub` and answer 2xx, also when there's no such account. See [Deleting an identity](#deleting-an-identity).

The bored repo is the reference implementation: `idtoken.js` (server), `finishIdSignIn` in `public/secure.js`, and
`/api/id/deleted` in `server.js`.

## Ways to sign in, and retiring old ones

| Way | Status | |
|---|---|---|
| **Account key** | Every new identity | A random secret the page generates, like `6J0-3P2C-9YF1-3CYC-TCXV-N7G7-P1KE-SN4H`: 26 Crockford base32 characters (130 bits) and 2 check characters that catch typos. No username: the key finds the identity and proves it. Password managers save it under the username "6j0.org account key", and the page offers it as a file. Before it's saved, the person types its last 4 characters back. It can be replaced from the manage page (the old one stops working). |
| **Passkey** | Turned off for now | Passkey sign-in and adding passkeys are off (`PASSKEYS_ENABLED` in `public/id.js` and `server.js`) until PRF works in the passkey managers people use. Existing passkeys still show on the manage page, where they can be removed or used to confirm it's you. When on: optional, next to an account key. One-tap sign-in when the passkey manager does PRF. PRF still fails with some (Bitwarden, for one), and a passkey without it can sign but can't unlock anything, so the server won't add a passkey to an identity without an account key or password to fall back on, and there's no way to create an identity with only a passkey. |
| **Username + password** | Retiring | Existing ones still sign in, but new ones can't be made or changed. After each password sign-in, until the identity has an account key, the page asks to switch, with "Remove my old username and password" checked; "Not now" still signs in. The manage page keeps asking. A password can only be removed once there's an account key. |

The plan is to move people from **username + password** to **account key** (and, once passkeys are back on,
**account key + passkey**), and later, once PRF works in the passkey managers people actually use, to **passkeys on
their own**. That last step is a policy change in
`hasFallback` (`server.js`) and the manage page, not a new design.

Adding any way in (an account key, a replacement one, or a passkey) and deleting the identity need a fresh check that
it's the owner, not just a session: `proveOwner` in `server.js`, with the account key, the password, or a passkey
assertion against a challenge from `POST /api/proof/options`. The page unlocks the root secret in the same step.

### Who uses what

Each way records when it was added and last used, and the server keeps anonymous daily counts (`daily_counts`: no
user IDs) of sign-ins by way, new account keys, switches from passwords, removed passwords, new passkeys, what
browsers said about PRF at account key and password sign-ins (`prf-capable:yes|no|unknown`, from
`getClientCapabilities`), and passkeys that turned out not to do PRF (`prf-unsupported:*`, reported by the page).
To see them:

```sh
npm run stats        # last 30 days; npm run stats -- 90 for 90
```

It prints identities by the combination of ways they have, identities that used each way in the window, passwords
unused for 90+ days, and the event totals. Passwords can go when few identities still have one and those few haven't
used it in months (warn them first, on the manage page). Passkeys can stand alone when `prf-unsupported` is rare
next to `add:passkey` and `signin:passkey`, and `prf-capable:no` is rare.

## Just start (unsaved identities)

"Just start, and save your account later" on the sign-in page makes an identity with one click and goes straight
back to the app. It's made like any other, with an account key, but the person doesn't see the key yet: the page
keeps it in IndexedDB (next to the root secret) and signs in with it whenever the session has run out. Until the
person saves it, the identity lives only in that browser.

- **Saving** is the usual new-key screen (password manager or file, then type the last 4 characters back), from the
  manage page or `/#save`. Then `POST /api/account-key/saved` sets `users.saved_at`, and the page deletes its copy.
  Typing the key in to sign in, or replacing it, also counts as saving it.
- **Until then**, the manage page warns at the top, passkeys can't be added (a passkey with nobody holding the account
  key could lock them out), signing out asks first (it deletes the only copy of the key), and deleting confirms with
  the stored key, after a `confirm()`.
- **Apps** get `saved: false` in the token (see step 4 above) and should warn and link to `/#save`.
- **Unused ones are deleted.** `users.last_seen_at` is updated at every sign-in and signed-in request (at most hourly).
  Unsaved identities not seen for `UNSAVED_TTL_DAYS` (90) are deleted like any other, so apps erase their accounts:
  their browser data is almost certainly gone, and nobody can ever sign in to them again.
- **Browsers clear storage.** Safari deletes a site's script-writable storage, IndexedDB included, after 7 days of
  browser use without the person interacting with it, and it can treat a site that only ever redirects people back as
  a bounce tracker. An unsaved identity that only passes through `/authorize` can vanish that way on iPhones within a
  week or two. The page asks for persistent storage (`navigator.storage.persist()`, which Firefox asks the person
  about), but that doesn't stop Safari. This is why apps should keep warning until the identity is saved.
- Counted: `create:unsaved`, `signin:unsaved` (sign-ins with the stored key), `save:account-key`, and
  `expire:unsaved`. `npm run stats` also shows how many are unsaved, and how many of those haven't been used for 30
  days.

## Deleting an identity

At the bottom of the page, "Delete your identity" lists every app in `APPS` and says that deleting the identity
deletes the person's accounts in all of them. To confirm, they prove it's them again with their account key, a
passkey, or their password: a session alone can't delete an identity. Apps can link to `/#delete` to go straight
there, after sign-in if needed.

`POST /api/identity/delete` takes `{ proof }` (see `proveOwner` in `server.js`: a passkey assertion against a challenge
from `POST /api/proof/options`, or the account key's or password's auth key), then deletes the identity, with its
account key, passkeys, password, and sessions, and queues a notice for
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
(`public/pii.js`, shared by the page and the server). No new usernames are made any more, so it only explains why an
invalid username typed at password sign-in can't be anyone's (most often, it's an email address). It can go along
with passwords. It isn't on the npm registry, so `package.json` points at its
git repository by tag. It needs **[libphonenumber-js](https://www.npmjs.com/package/libphonenumber-js)** (MIT) for
phone numbers: the page gets that package's one-file bundle (`/lib/libphonenumber-min.js`) through the small
wrapper `public/libphonenumber.js`, and the import map points both package names at those files.

### @noble/hashes

**[@noble/hashes](https://github.com/paulmillr/noble-hashes) 2.4.0** (MIT, npm dependency), for Argon2id, which
WebCrypto doesn't have. Only password sign-in uses it (account keys are random, so they need no slow key
derivation), so it can go along with passwords. `server.js` serves six of its files (`argon2.js` and what it imports) from `node_modules` at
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
| Root secret: random 32 bytes per identity, wrapped under a key from each way to sign in: the account key, `HKDF(PRF output)` for each passkey, and the password. The server stores only the wrapped copies. | `public/id.js` |
| Account key: HKDF turns its 26 characters into a lookup and an auth key, which the browser sends (the server stores the SHA-256 of each and finds the identity by the lookup's), and a key that wraps the root secret and never leaves the browser. 130 random bits, so a fast hash is enough and nothing is left to guess, online or from a stolen database. | `public/id.js`, `server.js` |
| After sign-in, the root secret stays in IndexedDB as a non-extractable key, so apps sign in without another passkey prompt until you sign out here. | `public/id.js` |
| App key: `HKDF(root, salt "6j0-id", info "6j0/v1/app/<name>")`. | `public/id.js` |
| Password (retiring): the page runs `Argon2id(password, random salt, m=64 MiB, t=3, p=1)` and splits it with HKDF into an auth key (sent to sign in; the server stores `scrypt(auth key)`) and a key that wraps the root secret like a passkey's (never leaves the browser). The password itself is never sent. The cost is stored per password, and the server rejects anything below the current one. Anyone with the database can still guess weak passwords offline, one reason they're being retired. | `public/id.js`, `server.js` |
| Unknown usernames get a stable fake salt from `/api/password/prelogin`, and the same "Wrong username or password" (after the same scrypt work) as wrong passwords, so usernames can't be probed that way. | `server.js` |
| Tokens: EdDSA JWT, 2-minute lifetime, `{iss, sub, aud, nonce, iat, exp, jti}`. Deletion notices are the same without `nonce`, plus `events: {"6j0/v1/identity-deleted": {}}`. | `tokens.js`, `server.js` |
| Passkey verification (`node:crypto` only). | `webauthn.js` (shared with bored) |

## TODO

- [ ] **P0: Rate limiting** on passkey sign-in. Account key and password routes have basic in-memory limits (per IP,
  plus 10 password sign-in attempts per username per 15 minutes); behind a proxy, set `TRUST_PROXY=1`. The
  per-username limit also lets anyone lock a username out for 15 minutes (another reason passwords are going).
- [ ] **P1: Retire passwords.** Watch `npm run stats`. When few identities still have one, warn on the manage page
  with a date, then turn off password sign-in and drop Argon2id, `@noble/hashes`, eat-the-pii, and libphonenumber-js.
- [ ] **P2: Turn passkeys back on** (`PASSKEYS_ENABLED` in `public/id.js` and `server.js`) once PRF works in the
  passkey managers people use, after the recheck below.
- [ ] **P2: Let passkeys stand alone** once PRF is common in the passkey managers people use (see
  [Who uses what](#who-uses-what)): relax `hasFallback` in `server.js` and the manage page's nudges.
- [ ] **P2: Removing an account key or passkey doesn't need a fresh check,** only a session. It can't lock the owner
  out (there's always a way left), but a stolen session could remove a passkey.
- [ ] **P0: Back up the volume.** Losing the database loses every identity, and with it every app's encrypted data.
  Losing the signing key just means apps re-fetch the new one.
- [ ] **P1: This page can derive every app's key** for whoever signs in, so a compromised id.6j0.org (or its
  deployment) is a compromise of every app. Keep it minimal: no third-party code, strict CSP, separate deployment.
- [ ] **P1: Session lifetime and revocation.** Identity sessions last 30 days, with no "sign out everywhere".
  Session tokens are stored unhashed.
- [ ] **P1: Signing out here doesn't sign you out of apps** that already have their own session.
- [ ] **P2: Passkey challenges live in process memory,** so run one replica.
- [ ] **P2: Removing a passkey or replacing the account key doesn't rotate the root secret** (rotating it would
  change every app key). Anyone who already had the old key or passkey's PRF output, and a wrapped copy, keeps it.
- [ ] **P2: Recheck PRF support in password managers** (Bitwarden, KeePassXC, Proton Pass, 1Password). As of
  2026-11-15 no free, open-source one ships it; details in the bored repo's `TODO.md`. Update `PRF_ADVICE` when that
  changes.
