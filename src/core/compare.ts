import { changingCommand } from './leads.js';
import { createHash } from 'node:crypto';
import { z } from 'zod';
import type { Engine } from './engine.js';
import { authHeadersOf, buildReplay } from './accessTester.js';
import { signInUser } from './actions3.js';
import { looksText } from './httpText.js';
import { actorLabel, BlockedError, type RequestRecord } from './types.js';

/** Where each value of a JSON reply stands: `people[].name` holds every name in the list. */
export function leavesOf(text: string): Map<string, Set<string>> | null {
  let o: unknown;
  try { o = JSON.parse(text); } catch { return null; }
  if (!o || typeof o !== 'object') return null;
  const out = new Map<string, Set<string>>();
  let n = 0;
  const go = (v: unknown, at: string, depth: number) => {
    if (n++ > 50_000 || depth > 30) return;
    if (Array.isArray(v)) { for (const x of v) go(x, `${at}[]`, depth + 1); return; }
    if (v && typeof v === 'object') { for (const [k, x] of Object.entries(v)) go(x, at ? `${at}.${k}` : k, depth + 1); return; }
    if (v === null || v === '') return;
    (out.get(at) ?? out.set(at, new Set()).get(at)!).add(String(v));
  };
  go(o, '', 0);
  return out;
}

/** A value that says something by itself. A count, a flag or a common word is in many replies by chance. */
export const telling = (v: string, names: string[]) => v.length >= 5 && v.length <= 400 && !/^(true|false|none|null|undefined|default|public|private|admin|active|image|photo|video|\d{1,7}(\.\d+)?|\d{4}-\d{2}-\d{2})$/i.test(v) && !names.some((n) => n.toLowerCase() === v.toLowerCase());
/** The value as a whole, not as a part of a longer word. */
export function holds(text: string, v: string): boolean {
  const word = (c: string | undefined) => !!c && /[\p{L}\p{N}_]/u.test(c);
  for (let i = text.indexOf(v); i >= 0; i = text.indexOf(v, i + 1)) if (!(word(text[i - 1]) && word(v[0])) && !(word(text[i + v.length]) && word(v.at(-1)))) return true;
  return false;
}

interface Seen { who: string; id: number; status: number | null; url: string; path: string; text: string | null; leaves: Map<string, Set<string>> | null; what: string }
const good = (s: { status: number | null }) => s.status !== null && s.status >= 200 && s.status < 300;

/** What one user was refused, or had left out, and still got in another field or from another address. */
export function contradictions(rows: Seen[][], names: string[]) {
  const out: { value: string; withheldFrom: string; at: string; seenThereBy: string; butGivenAt: string; requests: { owner: number; other: number; given: number } }[] = [], done = new Set<string>();
  for (const row of rows) for (const a of row) {
    if (!good(a) || !a.leaves) continue;
    for (const b of row) {
      if (b === a || b.who === a.who || (good(b) && !b.leaves)) continue;
      for (const [at, values] of a.leaves) for (const v of values) {
        if (!telling(v, names) || (good(b) && b.leaves?.get(at)?.has(v))) continue;
        for (const other of rows) for (const g of other) {
          if (g.who !== b.who || !good(g) || !g.text || g.path.includes(v) || g.path.includes(encodeURIComponent(v))) continue;
          const where = g.leaves ? [...g.leaves].find(([p, vs]) => !(g === b && p === at) && [...vs].some((x) => holds(x, v)))?.[0] : holds(g.text, v) ? 'the page' : undefined;
          // The same field under the same name in a list is the same record shown in another order.
          if (where === undefined || done.has(`${v}\0${b.who}`)) continue;
          done.add(`${v}\0${b.who}`);
          out.push({ value: v.slice(0, 160), withheldFrom: b.who, at: `${a.url}${good(b) ? `, field ${at}` : ` (answered ${b.status ?? 'nothing'})`}`, seenThereBy: a.who, butGivenAt: `${g.url}, ${where === 'the page' ? where : `field ${where}`}`, requests: { owner: a.id, other: b.id, given: g.id } });
        }
      }
    }
  }
  return out.slice(0, 25);
}

const urlOf = (r: Pick<RequestRecord, 'scheme' | 'host' | 'port' | 'path'>) => `${r.scheme}://${r.host}:${r.port}${r.path}`;
const NOBODY = 'signed out';

export function registerCompare(e: Engine) {
  const schema = z.object({
    requestIds: z.array(z.number().int()).min(1).max(8).describe('Recorded GET requests. Take several that show the same thing: its own page, a list, a search, an album, a share, an export.'),
    as: z.array(z.string()).max(5).optional().describe('Test users to send them as. All of them when left out. Signed out is always added.'),
  });
  const people = (p: { as?: string[] }) => [...(p.as ?? Object.keys(e.identities)), NOBODY];
  e.define({
    name: 'access.compare', tool: 'access', effect: 'network', schema,
    description: 'Fetch the same addresses as every test user and signed out, and show field by field who gets what. It also lists each value that a user was refused or had left out at one place, and still got at another: that is where sharing and privacy rules break. Send it after you changed a sharing or privacy setting, with every address that shows the same thing. It confirms nothing. Record what is real with findings.proveWithheld or access.run.',
    targets: (e, p) => p.requestIds.flatMap((id) => { const r = e.store.getRequest(id); return r ? people(p).map(() => ({ url: urlOf(r), method: r.method })) : []; }),
    run: async (e, p, actor, reason, ctx) => {
      const who = people(p), again = new Set<string>(), rows: Seen[][] = [];
      for (const n of who) if (n !== NOBODY && !e.identities[n]) throw new Error(`No test user "${n}".`);
      if (who.length < 2) throw new BlockedError('There is no test user yet. Make one from the request that signed them in, with access.adoptSession.');
      for (const id of p.requestIds) {
        const rec = e.store.getRequest(id);
        if (!rec) throw new Error(`No request ${id}`);
        if (!['GET', 'HEAD'].includes(rec.method)) throw new BlockedError(`Request ${id} is a ${rec.method}. Only GET requests are compared, because each one is sent several times.`);
        const does = changingCommand(rec.path);
        if (does) throw new BlockedError(`Request ${id} runs the command ${does.slice(0, 40)}, which changes something, and comparing would run it ${who.length} times. Leave it out and compare what it changed instead. To test who may run it, send it once as the user who should not.`);
        const row: Seen[] = [], key = `${rec.host}:${rec.port}`, target = { scheme: rec.scheme as 'http' | 'https', host: rec.host, port: rec.port };
        for (const n of who) {
          const auth = () => (n === NOBODY ? null : e.identities[n].auth[key] ?? e.identities[n].auth[rec.host] ?? null);
          if (n !== NOBODY && !auth()) throw new BlockedError(`${n} has no session on ${key}.`);
          const go = () => e.sendPatiently(actor, { target, bytes: buildReplay(rec, auth()), source: 'access', reason: reason ?? 'Compare what each user gets', identity: n, leadId: ctx.leadId });
          let r = await go();
          if (r.response.status === 401 && n !== NOBODY && e.identities[n].signIn && !again.has(n)) { again.add(n); await signInUser(e, actor, n, reason, ctx.leadId); r = await go(); }
          const s = e.store.getRequest(r.id)!, text = looksText(s.respBody, s.mime) ? s.respBody.toString('utf8') : null;
          row.push({ who: n, id: r.id, status: s.status, url: urlOf(rec), path: rec.path, text, leaves: text ? leavesOf(text) : null, what: s.status === null ? 'no answer' : `${s.status}, ${s.respBody.length} bytes${text === null && s.respBody.length ? ` of ${s.mime ?? 'binary'}, content ${createHash('sha256').update(s.respBody).digest('hex').slice(0, 8)}` : ''}` });
        }
        rows.push(row);
      }
      const show = (l: Seen, at: string) => (!good(l) ? 'refused' : !l.leaves ? 'not JSON' : l.leaves.has(at) ? [...l.leaves.get(at)!].slice(0, 3).join(' | ').slice(0, 120) + (l.leaves.get(at)!.size > 3 ? ` and ${l.leaves.get(at)!.size - 3} more` : '') : '-');
      const compared = rows.map((row) => {
        const open = row.filter((s) => good(s) && s.leaves), paths = new Set(open.flatMap((s) => [...s.leaves!.keys()]));
        const differ = open.length < 2 ? [] : [...paths].filter((at) => new Set(open.map((s) => [...(s.leaves!.get(at) ?? [])].join('\0'))).size > 1);
        return { url: row[0].url, got: Object.fromEntries(row.map((s) => [s.who, `${s.what} (request ${s.id})`])), differentFields: differ.slice(0, 60).map((at) => ({ field: at, ...Object.fromEntries(open.map((s) => [s.who, show(s, at)])) })), ...(differ.length > 60 ? { more: differ.length - 60 } : {}) };
      });
      const odd = contradictions(rows, Object.keys(e.identities));
      return { result: { withheldButGiven: odd, compared, note: odd.length ? 'Each of these is a place to look, not proof of a problem: a value may be meant to be visible in one place. Check what the project promises about it, then use findings.proveWithheld.' : 'Nothing that was held back at one of these addresses was given at another.' }, detail: `${rows.length} address${rows.length === 1 ? '' : 'es'} as ${who.length} users: ${odd.length} withheld in one place and given in another` };
    },
  });
  e.define({
    name: 'findings.proveWithheld', tool: 'findings', effect: 'draft',
    schema: z.object({
      value: z.union([z.string(), z.number()]).transform(String).pipe(z.string().min(5).max(400)).describe('The exact value, such as a name or an id you chose yourself. Five characters or more, because a short one can match by chance.'),
      ownerRequestId: z.number().int().describe('The owner\'s request whose reply holds the value.'),
      otherRequestId: z.number().int().describe('The same address, sent as the other user or signed out: refused, or without the value in that field.'),
      givenRequestId: z.number().int().optional().describe('Where the other user got the value anyway. Leave out when it is in the same reply, in another field.'),
      promise: z.string().min(10).max(1000).describe('Why the other user should not get it: the setting that is off, or the sentence in the project\'s documentation or code, with the file and line.'),
    }),
    description: 'Record that a user got a value at one place which the app holds back from them at another. A fixed rule checks the three replies. Whether the value was meant to be private is a judgement, so the finding waits for the tester\'s review and is not confirmed.',
    run: (e, p, actor, _reason, ctx) => {
      const get = (id: number) => { const r = e.store.getRequest(id); if (!r) throw new Error(`No request ${id}`); return r; };
      const a = get(p.ownerRequestId), b = get(p.otherRequestId), g = get(p.givenRequestId ?? p.otherRequestId);
      const userOf = (r: RequestRecord) => r.identity && r.identity !== NOBODY ? r.identity : Object.keys(authHeadersOf(r.reqHeaders)).length ? null : NOBODY;
      const [ua, ub, ug] = [a, b, g].map(userOf);
      if (!ua || !ub || !ug) throw new BlockedError('One of these requests carries a session of nobody known. Send them as test users, with `as`.');
      if (ua === ub) throw new BlockedError(`Requests ${a.id} and ${b.id} were both sent as ${ua}.`);
      if (ub !== ug) throw new BlockedError(`Request ${g.id} was sent as ${ug}, and ${b.id} as ${ub}. Both must be the user who should not get the value.`);
      if (a.method !== b.method || urlOf(a) !== urlOf(b)) throw new BlockedError(`Requests ${a.id} and ${b.id} are not the same request: one is ${a.method} ${a.path.slice(0, 120)}, the other ${b.method} ${b.path.slice(0, 120)}. Send the owner's request once more as the other user, and give that one.`);
      if (!telling(p.value, Object.keys(e.identities))) throw new BlockedError('That value is too common to show anything. Use one that you chose, such as an unusual name.');
      const text = (r: RequestRecord) => r.respBody.toString('utf8'), at = [...(leavesOf(text(a)) ?? [])].filter(([, v]) => [...v].some((x) => x === p.value)).map(([k]) => k);
      if (!good(a) || !at.length) throw new BlockedError(`The reply to request ${a.id} has no field with exactly that value.`);
      const theirs = good(b) ? leavesOf(text(b)) : null, held = good(b) ? at.filter((k) => theirs && !theirs.get(k)?.has(p.value)) : at;
      if (!held.length) throw new BlockedError(`The reply to request ${b.id} gives the value in the same field, so nothing is held back there. If ${ub} should not see it at all, use access.run.`);
      if (`${g.path}\n${g.reqBody.toString('utf8')}`.includes(p.value)) throw new BlockedError(`Request ${g.id} sent that value itself, so the reply may only repeat it.`);
      if (!good(g) || !holds(text(g), p.value)) throw new BlockedError(`The reply to request ${g.id} does not hold the value.`);
      const where = [...(leavesOf(text(g)) ?? [])].find(([, v]) => [...v].some((x) => holds(x, p.value)))?.[0];
      const id = e.store.addFinding({
        author: actorLabel(actor), kind: 'idor', status: 'needs_review', leadId: ctx.leadId,
        title: `Withheld in one place, given in another: ${g.method} ${g.host}:${g.port}${g.path.split('?')[0]}${where ? ` (${where})` : ''}`,
        proof: `${ua} gets ${JSON.stringify(p.value)} in ${held[0]} at ${a.path}. For ${ub}, that address ${good(b) ? 'leaves it out of that field' : `answers ${b.status}`}. ${ub} still gets it ${g.id === b.id ? `in the same reply${where ? `, in ${where}` : ''}` : `from ${g.path}${where ? `, in ${where}` : ''}`}. Not decided by a rule: whether ${ub} may see it. The agent's reason why not: ${p.promise}`,
        evidence: { labels: [`As ${ua}, who has it`, `As ${ub}, where it is held back`, ...(g.id === b.id ? [] : [`As ${ub}, where it is given`])], markersFound: [p.value], owner: ua, other: ub },
        requestIds: [...new Set([a.id, b.id, g.id])],
      });
      e.changed('findings');
      return { result: { findingId: id, status: 'needs_review' }, detail: `finding ${id}` };
    },
  });
}
