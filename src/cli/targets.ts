import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { ScopeRule } from '../core/types.js';

/**
 * Which targets may be tested. This computer is always allowed; anything else needs a person, once, in a terminal of their own.
 * It guards against accidents, not against an agent set on getting round it: an agent with a shell has other ways to send requests.
 */
export interface CliTarget { rule: Required<Pick<ScopeRule, 'host' | 'scheme' | 'port'>>; label: string; url: string; local: boolean }
export class UsageError extends Error {}
/** Only the person can go on from here. Commands end with exit code 3. */
export class NeedsPerson extends Error { readonly needsPerson = true; }

export function parseTarget(text: string): CliTarget {
  const t = text.trim();
  if (!t) throw new UsageError('Give the address to test, such as http://localhost:3000.');
  const bare = !/^[a-z][a-z0-9+.-]*:\/\//i.test(t);
  let u: URL;
  try { u = new URL(bare ? `${/^(localhost|127\.)/i.test(t) ? 'http' : 'https'}://${t}` : t); } catch { throw new UsageError(`"${text}" is not an address.`); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new UsageError('Only http and https addresses can be tested.');
  if (u.username || u.password) throw new UsageError('Leave the user name and password out of the address.');
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  if (host.startsWith('[')) throw new UsageError(host === '[::1]' ? 'Write localhost instead of [::1].' : 'IPv6 addresses are not supported. Use a name.');
  const local = host === 'localhost' || /^127\.\d+\.\d+\.\d+$/.test(host);
  if (local && !u.port) {
    // Port 80 has to be written out: "localhost" alone usually means the port was forgotten.
    if (!/:\d+(\/|$)/.test(t.replace(/^[a-z]+:\/\//i, ''))) throw new UsageError('Say which port on this computer, such as http://localhost:3000.');
  }
  // *.example.com is a company; *.com and * are not.
  if (host.includes('*') && (!/^\*\.[^*]+\.[^*]+$/.test(host))) throw new UsageError('A wildcard must look like *.example.com.');
  const scheme = u.protocol === 'https:' ? 'https' : 'http';
  const port = Number(u.port) || (scheme === 'https' ? 443 : 80);
  const url = `${scheme}://${host}${u.port ? `:${u.port}` : ''}`;
  return { rule: { host, scheme, port }, label: `${host}:${port}`, url, local };
}

interface Approval { url: string; until: number }
export class Approvals {
  constructor(private dataDir: string) {}
  private get file() { return path.join(this.dataDir, 'approved.json'); }
  private read(): Approval[] { try { return (JSON.parse(fs.readFileSync(this.file, 'utf8')) as Approval[]).filter((a) => a.until > Date.now()); } catch { return []; } }
  list(): Approval[] { return this.read(); }
  add(url: string, days: number) {
    fs.mkdirSync(this.dataDir, { recursive: true });
    fs.writeFileSync(this.file, JSON.stringify([...this.read().filter((a) => a.url !== url), { url, until: Date.now() + days * 86_400_000 }], null, 2), { mode: 0o600 });
  }
  /** Throws unless this target may be tested now. */
  check(t: CliTarget) {
    if (t.local || this.read().some((a) => a.url === t.url)) return;
    throw new NeedsPerson(`${t.url} is not on this computer, so a person has to allow it first.\nAsk them to run this in a terminal of their own, and wait for them:\n\n  ${launcher()} approve ${t.url}\n\nDo not run it for them, and do not test it another way.`);
  }
}

/** How this copy of Delicti is started, for messages people can paste. */
export const launcher = () => { const f = process.argv[1] ?? ''; return /[\\/]node_modules[\\/]/.test(f) ? 'npx @caplanmaor/delicti' : `node "${/delicti(\.mjs)?$/.test(f) ? f : 'bin/delicti.mjs'}"`; };

// ---------------------------------------------------------------- approval for CI
// The checksum catches typing mistakes and made-up values. It is not a signature: whoever can edit the CI settings can allow a target.
const sum = (s: string) => createHash('sha256').update(`delicti ci approval 1 ${s}`).digest('hex').slice(0, 16);
export function ciCode(url: string, days: number, now = Date.now()): string {
  const body = Buffer.from(JSON.stringify({ url, until: now + days * 86_400_000 })).toString('base64url');
  return `delicti-ok.${body}.${sum(body)}`;
}
export function checkCiCode(code: string | undefined, t: CliTarget, now = Date.now()) {
  if (t.local) return;
  const how = `A person can make one with: ${launcher()} approve ${t.url} --ci --days 30\nand save it as the secret DELICTI_APPROVAL.`;
  if (!code) throw new NeedsPerson(`${t.url} is not on this computer, and DELICTI_APPROVAL is not set. ${how}`);
  const [head, body, check] = code.trim().split('.');
  if (head !== 'delicti-ok' || !body || check !== sum(body)) throw new NeedsPerson(`DELICTI_APPROVAL is not a valid approval. ${how}`);
  const a = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as Approval;
  if (a.url !== t.url) throw new NeedsPerson(`DELICTI_APPROVAL is for ${a.url}, not ${t.url}. ${how}`);
  if (a.until < now) throw new NeedsPerson(`DELICTI_APPROVAL ran out on ${new Date(a.until).toISOString().slice(0, 10)}. ${how}`);
}
