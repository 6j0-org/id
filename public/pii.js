// Personal info in usernames, found with @devopscoop/eat-the-pii: emails (including spelled-out ones like
// "me-at-gmail-dot-com"), phone numbers, social handles, card, bank, and Social Security numbers, and street
// addresses. Shared by the page and the server. In the browser, the import map in index.html points the package
// names at files the server serves from node_modules.
import { findPii } from '@devopscoop/eat-the-pii';

const WHAT = {
  email: 'an email address', phone: 'a phone number', link: 'a link to a profile', handle: 'a social media handle',
  card: 'a payment card number', iban: 'a bank account number', ssn: 'a Social Security number', address: 'a street address',
};

// "a", "a or b", "a, b, or c"
const anyOf = (xs) => xs.length < 3 ? xs.join(' or ') : `${xs.slice(0, -1).join(', ')}, or ${xs.at(-1)}`;

// Why `name` can't be a username because of personal info in it, or '' if there's none. Every type counts, even
// addresses (which eat-the-pii only warns about by default): a username is never the place for any of it.
export function usernamePii(name) {
  const findings = findPii(String(name ?? '').trim(), { severity: { address: 'block' } });
  if (!findings.length) return '';
  const types = [...new Set(findings.map(f => f.type))];
  const matches = [...new Set(findings.map(f => `"${f.match}"`))];
  return `Your username looks like it contains ${anyOf(types.map(t => WHAT[t]))} (${matches.join(', ')}). `
    + "6j0.org doesn't allow personal info in usernames, because we don't want to know it. Pick a username without any.";
}
