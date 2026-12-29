import { createHash } from 'node:crypto';
import type { Store } from './store.js';
import type { RawResponse } from './rawSender.js';
import { header, type ParsedRequest } from './httpText.js';

/** Many targets lock an account after three to five wrong passwords. Agents stop before that. */
const MAX_REFUSED = 2;
const HOLD_MS = 30 * 60_000;

const PASSWORD = /^(pass|passwd|password|pwd|pin|passcode|passphrase|(user|login|current|account)[_-]?(pass|password|passwd|pwd))$/i;
/** Setting a password, not signing in with one. */
const NEW_PASSWORD = /new|confirm|repeat|again|password_?2|verify/i;
const ACCOUNT = /^(user|username|user[_-]?name|login|login[_-]?id|email|e-?mail|email[_-]?address|account|identifier|name|phone|user[_-]?id)$/i;

/** An address that makes an account: `/register`, or a plain POST to `/users`. */
const REGISTERS = /\/(register|registration|sign-?up|create-?account|users|accounts)\/?(?:\?|$)/i;

export const isRegistering = (req: ParsedRequest) => req.method.toUpperCase() === 'POST' && REGISTERS.test(req.target);

export interface SignInAttempt { account: string; basic: boolean; /** Everything in the request that may name the account, and a hash of the password to know it again. */ names?: string[]; secret?: string }

function fieldsIn(value: unknown, depth = 0): [string, string][] {
  if (!value || typeof value !== 'object' || depth > 3) return [];
  return Object.entries(value).flatMap(([k, v]): [string, string][] => (typeof v === 'string' || typeof v === 'number' ? [[k, String(v)]] : fieldsIn(v, depth + 1)));
}

/** The account a request tries to sign in to, or null when it is not a sign-in to a named account. */
export function signInOf(req: ParsedRequest): SignInAttempt | null {
  const auth = header(req.headers, 'authorization') ?? '';
  const basic = /^Basic\s+(\S+)/i.exec(auth);
  if (basic) return { account: Buffer.from(basic[1], 'base64').toString('utf8').split(':')[0].toLowerCase(), basic: true };
  // A request that already carries a token is made by someone signed in, such as a profile change that includes a password.
  if (auth || !/^(GET|POST)$/i.test(req.method)) return null;
  const q = req.target.indexOf('?');
  const fields: [string, string][] = q === -1 ? [] : [...new URLSearchParams(req.target.slice(q + 1))];
  const body = req.body.length <= 100_000 ? req.body.toString('utf8') : '';
  if (/^\s*[{[]/.test(body)) { try { fields.push(...fieldsIn(JSON.parse(body))); } catch { /* not JSON */ } }
  else if (/x-www-form-urlencoded/i.test(header(req.headers, 'content-type') ?? '')) fields.push(...new URLSearchParams(body));
  if (!fields.some(([k]) => PASSWORD.test(k)) || fields.some(([k]) => NEW_PASSWORD.test(k) && /pass|pwd/i.test(k))) return null;
  // Without a name there is no account to lock, as with a PIN on its own.
  const names = [...new Set(fields.filter(([k]) => ACCOUNT.test(k)).map(([, v]) => v.trim().toLowerCase()).filter(Boolean))], account = names[0];
  const password = fields.find(([k]) => PASSWORD.test(k))?.[1] ?? '';
  return account ? { account, basic: false, names, secret: createHash('sha256').update(password).digest('hex') } : null;
}

/** What an answer says about a sign-in. Null when it does not say, such as a server error. A form that answers 200 with an error on the page is taken as accepted: the status is all that is read. */
export function signInResult(req: ParsedRequest, attempt: SignInAttempt, res: Pick<RawResponse, 'status' | 'headers'>): 'refused' | 'accepted' | null {
  const s = res.status;
  if (s === null) return null;
  // With HTTP Basic a 403 means the password was right but the page is not allowed.
  if (s === 401 || (s === 403 && !attempt.basic)) return 'refused';
  if (s >= 200 && s < 300) return 'accepted';
  if (s < 300 || s > 399 || attempt.basic) return null;
  const path = (u: string) => { try { return new URL(u, 'http://x').pathname; } catch { return u; } };
  const to = header(res.headers, 'location');
  // Sent back to the form it came from: the usual answer of an HTML form to a wrong password.
  if (to && path(to) === path(req.target)) return 'refused';
  return header(res.headers, 'set-cookie') ? 'accepted' : null;
}

interface Tally { refused: number; last: number }

/**
 * Keeps agents from locking an account. After two refused sign-ins in a row to one account on one host, further ones are
 * not sent until one is accepted or 30 minutes have passed. Kept in the project, so restarting does not clear it.
 * An account an agent made in this test is nobody's to lose, so it may be locked: how else to test the lock itself?
 */
export class SignInGuard {
  constructor(private store: () => Store) {}
  private all() { return this.store().kvGet<Record<string, Tally>>('signIns', {}); }

  /** Accounts agents registered here, with a hash of the password. `true` once that password was accepted, which shows the account is the one they made. */
  private made() { return this.store().kvGet<Record<string, string | true>>('madeAccounts', {}); }

  /** Remembers an account an agent registered. Only a 201 or 204 counts: a page that says the name is taken often answers 200. */
  noteMade(host: string, req: ParsedRequest, a: SignInAttempt, status: number | null) {
    const made = this.made(), known = this.all();
    if ((status !== 201 && status !== 204) || !a.secret || !isRegistering(req)) return;
    const fresh = (a.names ?? []).map((n) => `${host} ${n}`).filter((k) => !made[k] && !known[k]);
    if (fresh.length) this.store().kvSet('madeAccounts', { ...made, ...Object.fromEntries(fresh.map((k) => [k, a.secret!])) });
  }

  held(host: string, a: SignInAttempt, now = Date.now()): string | null {
    if (this.made()[`${host} ${a.account}`] === true) return null;
    const t = this.all()[`${host} ${a.account}`];
    if (!t || t.refused < MAX_REFUSED || now - t.last >= HOLD_MS) return null;
    return `Sign-in not sent: ${host} refused the last ${t.refused} sign-ins for ${a.account.slice(0, 60)}, and another could lock the account. Do not try other passwords. Ask the tester to check the account, or register an account of your own for this and sign in to it once: that one you may lock. Agents can try again in ${Math.ceil((HOLD_MS - (now - t.last)) / 60_000)} minutes, or once the tester has signed in to it from Request Sender.`;
  }

  note(host: string, a: SignInAttempt, result: 'refused' | 'accepted' | null, now = Date.now(), registered = false) {
    if (!result) return;
    const all = this.all();
    const key = `${host} ${a.account}`, made = this.made();
    if (result === 'accepted' && a.secret && made[key] === a.secret && !registered) this.store().kvSet('madeAccounts', { ...made, [key]: true });
    if (result === 'refused') all[key] = { refused: (all[key]?.refused ?? 0) + 1, last: now };
    else if (all[key]) delete all[key];
    else return;
    // Names tried once and never again would pile up; only recent ones can hold anything back.
    for (const [k, t] of Object.entries(all)) if (now - t.last >= HOLD_MS && k !== key) delete all[k];
    this.store().kvSet('signIns', all);
  }
}
