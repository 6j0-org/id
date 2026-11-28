// Which ways to sign in identities have and use, to decide when an old one can go. Run: npm run stats
// (uses DB_PATH like the server). Only counts: nothing here names a person.
import { db } from './db.js';

const DAYS = Number(process.argv[2] || 30);
const table = (title, rows) => {
  console.log(`\n${title}`);
  if (!rows.length) return console.log('  (none)');
  const w = Math.max(...rows.map(([k]) => String(k).length));
  for (const [k, v] of rows) console.log(`  ${String(k).padEnd(w)}  ${String(v).padStart(6)}`);
};

// Every identity, by the combination of ways it has.
const combos = db.prepare(`
  SELECT EXISTS (SELECT 1 FROM account_keys a WHERE a.user_id = u.id) AS ak,
         EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = u.id) AS pk,
         EXISTS (SELECT 1 FROM passwords w WHERE w.user_id = u.id) AS pw,
         COUNT(*) AS n
  FROM users u GROUP BY ak, pk, pw ORDER BY n DESC`).all();
const label = (r) => [r.ak && 'account key', r.pk && 'passkey', r.pw && 'password'].filter(Boolean).join(' + ') || 'nothing';
const total = combos.reduce((s, r) => s + r.n, 0);
table(`Identities by ways to sign in (${total} in all)`, combos.map(r => [label(r), r.n]));

// "Just start" identities whose account key isn't saved yet: how many, and how many look abandoned. The events below
// say how many were started (create:unsaved), saved (save:account-key), and deleted unused (expire:unsaved).
const unsaved = (where = '') => db.prepare(`SELECT COUNT(*) n FROM users WHERE saved_at IS NULL ${where}`).get().n;
table('Unsaved identities', [
  ['all', unsaved()],
  ['not used for 30+ days', unsaved(`AND last_seen_at < datetime('now', '-30 days')`)],
]);

// Identities that used each way in the window, from each way's last_used_at. A password still in use is someone
// who hasn't switched yet; one unused for months can go with little harm.
const used = (sql) => db.prepare(sql).get(`-${DAYS} days`).n;
table(`Identities that used each way in the last ${DAYS} days`, [
  ['account key', used(`SELECT COUNT(*) n FROM account_keys WHERE last_used_at >= datetime('now', ?)`)],
  ['passkey', used(`SELECT COUNT(DISTINCT user_id) n FROM passkeys WHERE last_used_at >= datetime('now', ?)`)],
  ['password', used(`SELECT COUNT(*) n FROM passwords WHERE last_used_at >= datetime('now', ?)`)],
]);
table('Passwords not used for', [
  ['90+ days (or never)', db.prepare(`SELECT COUNT(*) n FROM passwords WHERE last_used_at IS NULL OR last_used_at < datetime('now', '-90 days')`).get().n],
]);

// Daily counts (server.js count()), summed over the window. prf-capable:* is what browsers said at account key and
// password sign-ins; prf-unsupported:* is passkeys that turned out not to do PRF. Together they say how close
// passkeys are to standing on their own.
table(`Events in the last ${DAYS} days`, db.prepare(`
  SELECT event, SUM(n) n FROM daily_counts WHERE day >= date('now', ?) GROUP BY event ORDER BY event`)
  .all(`-${DAYS} days`).map(r => [r.event, r.n]));
