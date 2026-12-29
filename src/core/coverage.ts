import { openIdeas } from './ideas.js';
import { unfinishedResearch } from './native/research.js';
import type { Engine } from './engine.js';
import type { Finding, RequestSummary } from './types.js';
import type { Store } from './store.js';
import { inScope, SAFE_METHODS } from './scope.js';
import { endpointKeys, endpointOf, graphOf, startPageReplies, STATIC } from './leads.js';
import { authHeadersOf } from './accessTester.js';

/**
 * What was checked on each endpoint, judged only from requests that were sent and answered. Nothing an agent says counts.
 * A check that was made is not a promise that the endpoint is safe: it says the obvious test for that problem ran.
 */
export const CHECKS = {
  users: 'Another user reads it',
  signedOut: 'Signed out',
  change: 'Another user changes it',
  input: 'Hostile input',
  fields: 'Extra fields',
} as const;
export type Check = keyof typeof CHECKS;
export interface Cell {
  /** found: a confirmed finding. done: the check ran. open: it applies and has not run. na: it does not apply here, or cannot be made. */
  state: 'found' | 'done' | 'open' | 'na';
  why: string;
  requestIds: number[];
  findingId?: number;
  /** The check ran and something looked wrong. Not proof: somebody has to look. */
  look?: boolean;
  /** Not applicable only because it could not be made here, which a report has to say. */
  cannot?: boolean;
}
export interface CoverageRow { path: string; checks: Record<Check, Cell> }
export interface Neighbour { findingId: number; path: string; check: Check }
export interface Coverage { rows: CoverageRow[]; made: number; total: number; neighbours: Neighbour[]; skipped: Skipped[] }
export interface Skipped { short: string; tell: string }

/** How many different unlinked addresses count as having looked for hidden ones. */
const MIN_GUESSES = 8;
const ACCOUNT = /^(me|self|profile|account|user|member|customer|settings|preferences)s?$/i;
const PRIVILEGE = /["']?\b(roles?|is_?admin|admin|is_?staff|permissions?|plan|tier|groups?|access_?level)["']?\s*[:=]/i;
const SIGN_IN = /^(log-?in|log-?out|sign-?in|sign-?out|sign-?up|register|tokens?|oauth2?|auth|session|sessions)$/i;
/** Pages that show everybody's data without naming a record. */
const STAFF = /^(admin|internal|staff|manage|management|debug|exports?|reports?|audit|backups?|users|accounts|customers|members|files|uploads)$/i;
const HOSTILE = /['"<>`]/;

/** What a recorded request holds, worked out once: a request never changes after it is answered. */
interface Facts { auth: boolean; params: string[]; hostile: boolean; privilege: boolean }
const known = new WeakMap<Store, Map<number, Facts>>();
function factsOf(store: Store, s: RequestSummary): Facts {
  let all = known.get(store);
  if (!all) known.set(store, (all = new Map()));
  const had = all.get(s.id);
  if (had) return had;
  const r = store.getRequest(s.id)!;
  const fields: [string, unknown][] = [];
  const q = r.path.indexOf('?');
  if (q !== -1) fields.push(...new URLSearchParams(r.path.slice(q + 1)));
  const body = r.reqBody.length <= 200_000 ? r.reqBody.toString('utf8') : '';
  if (/^\s*[{[]/.test(body)) {
    const walk = (v: unknown, name: string, depth: number) => {
      if (v && typeof v === 'object' && depth < 5) for (const [k, x] of Object.entries(v)) walk(x, Array.isArray(v) ? name : k, depth + 1);
      else fields.push([name, v]);
    };
    try { walk(JSON.parse(body), '', 0); } catch { fields.push(['body', body]); }
  } else if (body.includes('=')) fields.push(...new URLSearchParams(body));
  const facts: Facts = {
    auth: Object.keys(authHeadersOf(r.reqHeaders)).length > 0,
    params: [...new Set(fields.map(([k]) => k).filter(Boolean))].slice(0, 50),
    hostile: fields.some(([, v]) => typeof v === 'string' && HOSTILE.test(v)),
    privilege: !SAFE_METHODS.has(r.method) && PRIVILEGE.test(body),
  };
  if (s.status !== null) all.set(s.id, facts);
  return facts;
}

/** An answer that says something about the target. A rate limit or a gateway error does not. */
const answered = (r: RequestSummary) => r.status !== null && r.status !== 429 && !(r.status >= 502 && r.status <= 504);
const opened = (r: RequestSummary) => r.status !== null && r.status >= 200 && r.status < 300;
const parts = (path: string) => path.slice(path.indexOf('/')).split('/').filter(Boolean);

/** True when the reply holds one of this user's markers and nobody else's: a record of their own. */
function ownRecord(e: Engine, r: RequestSummary): boolean {
  const ids = e.identities;
  if (!r.identity || !ids[r.identity]) return false;
  const mine = ids[r.identity].markers.filter((m) => m.length >= 3);
  const others = Object.entries(ids).filter(([n]) => n !== r.identity).flatMap(([, i]) => i.markers).filter((m) => m.length >= 3 && !mine.includes(m));
  const text = e.store.getRequest(r.id)?.respBody.toString('utf8') ?? '';
  return /^\s*\{/.test(text) && mine.some((m) => text.includes(m)) && !others.some((m) => text.includes(m));
}

/** Whose record an address is: the user whose own data it returns, or else the first one it was opened for. Their own change to it tests nothing. */
function ownerOf(e: Engine, same: RequestSummary[]): string | null {
  const reads = same.filter((r) => SAFE_METHODS.has(r.method) && opened(r));
  return (reads.find((r) => ownRecord(e, r)) ?? reads[0] ?? same.find(opened))?.identity ?? null;
}

/** A field such as role that a user sent for their own record and that came back changed. */
function stuckField(e: Engine, own: RequestSummary[], tries: RequestSummary[]): { id: number; field: string } | null {
  const json = (id: number, part: 'reqBody' | 'respBody'): Record<string, unknown> => { try { const v = JSON.parse(e.store.getRequest(id)?.[part].toString('utf8') ?? ''); return v && typeof v === 'object' && !Array.isArray(v) ? v : {}; } catch { return {}; } };
  for (const t of tries.filter(opened)) {
    const reply = json(t.id, 'respBody');
    for (const [field, v] of Object.entries(json(t.id, 'reqBody'))) {
      if (typeof v === 'object' || !PRIVILEGE.test(`${field}=`) || reply[field] !== v) continue;
      const before = own.filter((r) => r.id < t.id && SAFE_METHODS.has(r.method)).at(-1);
      const was = before && json(before.id, 'respBody');
      if (was && field in was && was[field] !== v) return { id: t.id, field };
    }
  }
  return null;
}

export function coverageOf(e: Engine): Coverage {
  const { keyOf } = endpointKeys(e.store, e.scope);
  const sent = e.store.allRequests().filter((r) => inScope(e.scope, `${r.scheme}://${r.host}:${r.port}${r.path}`));
  const every = new Map<string, RequestSummary[]>();
  for (const r of sent) { const k = keyOf(r); const had = every.get(k); if (had) had.push(r); else every.set(k, [r]); }
  const same = startPageReplies(e.store);
  const byPath = [...every].filter(([k, rs]) => !STATIC.test(k) && !k.includes('/../') && rs.some((r) => r.status !== null && r.status !== 404 && !same.has(r.id)));

  const users = Object.keys(e.identities).filter((n) => Object.keys(e.identities[n].auth).length);
  const confirmed = e.store.listFindings().filter((f) => f.status === 'confirmed');
  const foundAt = new Map<string, Finding>();
  for (const f of confirmed) for (const id of f.requestIds) {
    const r = e.store.getRequest(id);
    if (!r) continue;
    const check: Check | null = f.kind === 'idor' ? (SAFE_METHODS.has(r.method) ? 'users' : 'change') : f.kind === 'reflection' || f.kind === 'stored' || f.kind === 'redirect' || f.kind === 'callback' ? 'input' : null;
    if (check) foundAt.set(`${check} ${keyOf(r)}`, f);
  }

  const skippedFields = new Map(fieldChecks(e, sent, keyOf).map((s) => [s.key, s]));
  const rows = byPath.map(([path, rs]): CoverageRow => {
    const segs = parts(path);
    const cell = (check: Check, state: Cell['state'], why: string, by: RequestSummary[] = []): Cell => {
      const f = foundAt.get(`${check} ${path}`);
      return f ? { state: 'found', why: f.title, requestIds: f.requestIds.slice(0, 6), findingId: f.id } : { state, why, requestIds: by.slice(-6).map((r) => r.id) };
    };
    // What the browser recorded shows how the app is used. A check is a request somebody chose to send.
    const tests = rs.filter((r) => r.source !== 'proxy' && answered(r));
    const readable = rs.some((r) => SAFE_METHODS.has(r.method) && opened(r) && !!r.identity && r.identity !== 'signed out');
    const signIn = segs.some((s) => SIGN_IN.test(s));
    const params = [...new Set(rs.flatMap((r) => factsOf(e.store, r).params))];
    const names = segs.includes('{id}') || rs.some((r) => /[?&][^=]*(id|uuid|user|name|file|account)=/i.test(r.path));

    const twoUsers = (pick: (r: RequestSummary) => boolean) => {
      const byUrl = new Map<string, RequestSummary[]>();
      for (const r of rs) if (answered(r) && r.identity && r.identity !== 'signed out') { const had = byUrl.get(r.path); if (had) had.push(r); else byUrl.set(r.path, [r]); }
      return [...byUrl.values()].flatMap((same) => same.filter((r) => r.source !== 'proxy' && pick(r) && same.some((o) => o.identity !== r.identity) && (SAFE_METHODS.has(r.method) || r.identity !== ownerOf(e, same))));
    };
    const reads = signIn ? [] : twoUsers((r) => SAFE_METHODS.has(r.method));
    const changes = signIn ? [] : twoUsers((r) => !SAFE_METHODS.has(r.method));
    const out = tests.filter((r) => SAFE_METHODS.has(r.method) && (r.identity === 'signed out' || (!r.identity && !factsOf(e.store, r).auth)));
    const hostile = tests.filter((r) => factsOf(e.store, r).hostile);

    const parent = path.replace(/\/\{id\}.*$/, '');
    const makes = (every.get(parent) ?? []).filter((r) => r.method === 'POST' && answered(r));
    const cannot = (c: Cell): Cell => (c.state === 'na' ? { ...c, cannot: true } : c);
    const cannotMake = segs.some((s) => ACCOUNT.test(s)) ? 'Accounts are not created here, so nobody else\'s is changed.'
      : makes.length && !makes.some(opened) && makes.every((r) => [404, 405, 501].includes(r.status!)) ? 'Records of this kind cannot be created here, and nobody else\'s is changed.' : null;

    const fields = skippedFields.get(path);
    return {
      path,
      checks: {
        users: reads.length ? cell('users', 'done', `Read as ${[...new Set(reads.map((r) => r.identity))].join(' and ')}.`, reads)
          : signIn ? cell('users', 'na', 'Part of signing in.') : !readable ? cell('users', 'na', 'No test user has opened it.')
          : !names && !segs.some((s) => STAFF.test(s)) ? cell('users', 'na', 'Names no record, so each user is shown their own.')
          : users.length < 2 ? cannot(cell('users', 'na', 'Needs two test users.')) : cell('users', 'open', 'Only one test user has opened the same address.'),
        signedOut: out.length ? cell('signedOut', 'done', `Answered ${[...new Set(out.map((r) => r.status))].join(', ')}.`, out)
          : signIn || !readable ? cell('signedOut', 'na', signIn ? 'Part of signing in.' : 'No test user has opened it.') : cell('signedOut', 'open', 'Never requested without a session.'),
        change: changes.length ? cell('change', 'done', `${[...new Set(changes.map((r) => `${r.method} as ${r.identity}: ${r.status}`))].slice(0, 4).join(', ')}.`, changes)
          : signIn || !names || !segs.includes('{id}') || !readable ? cell('change', 'na', 'Does not name a record a test user can read.') : users.length < 2 ? cannot(cell('change', 'na', 'Needs two test users.'))
          : cannotMake ? cannot(cell('change', 'na', cannotMake)) : cell('change', 'open', 'No test user has tried to change a record another one made.'),
        input: hostile.length ? cell('input', 'done', `Tried a quote or an HTML tag in ${params.slice(0, 5).join(', ') || 'the address'}.`, hostile)
          : params.length ? cell('input', 'open', `Takes ${params.slice(0, 5).join(', ')}.`) : cell('input', 'na', 'Takes no input that was seen.'),
        fields: fields ? (fields.missing.length ? cell('fields', 'open', `${fields.missing.join(' and ')} with a field such as role not tried.`) : fields.stuck ? { ...cell('fields', 'done', `The reply to request ${fields.stuck.id} shows the new ${fields.stuck.field}, which was different before. Check whether it stuck.`, fields.by), look: true } : cell('fields', 'done', 'PUT and PATCH tried with a field that was not offered.', fields.by))
          : cell('fields', 'na', 'Not a user\'s own account record.'),
      },
    };
  }).sort((a, b) => a.path.localeCompare(b.path));

  const cells = rows.flatMap((r) => Object.values(r.checks)).filter((c) => c.state !== 'na');
  return { rows, made: cells.filter((c) => c.state !== 'open').length, total: cells.length, neighbours: neighboursOf(confirmed, rows, (id) => { const r = e.store.getRequest(id); return r ? keyOf(r) : null; }), skipped: skippedChecks(e, sent) };
}

/**
 * A missing check is rarely missing once: the routes next to a proven problem are the likeliest place for the next one.
 * Lists the open checks for the same kind of problem, closest first.
 */
function neighboursOf(confirmed: Finding[], rows: CoverageRow[], pathOf: (id: number) => string | null): Neighbour[] {
  const out: Neighbour[] = [];
  const taken = new Set<string>();
  for (const f of [...confirmed].sort((a, b) => a.id - b.id)) {
    const checks: Check[] = f.kind === 'idor' ? ['change', 'users'] : ['reflection', 'stored', 'redirect'].includes(f.kind) ? ['input'] : [];
    const home = f.requestIds.map(pathOf).find((p): p is string => !!p);
    if (!checks.length || !home) continue;
    const host = home.slice(0, home.indexOf('/'));
    const at = parts(home);
    const near = rows.filter((r) => r.path.slice(0, r.path.indexOf('/')) === host).flatMap((r) => {
      const p = parts(r.path);
      let shared = 0;
      while (shared < Math.min(at.length, p.length) && at[shared] === p[shared]) shared++;
      return checks.filter((c) => r.checks[c].state === 'open').map((check) => ({ findingId: f.id, path: r.path, check, rank: (r.path === home ? 100 : 0) + shared * 10 + (p.includes('{id}') === at.includes('{id}') ? 5 : 0) + (check === checks[0] ? 1 : 0) }));
    }).sort((a, b) => b.rank - a.rank || a.path.localeCompare(b.path));
    for (const n of near.filter((x) => !taken.has(`${x.check} ${x.path}`)).slice(0, 6)) { taken.add(`${n.check} ${n.path}`); out.push({ findingId: n.findingId, path: n.path, check: n.check }); }
  }
  return out;
}

/** The test users' own account records, and which ways of adding a field to them were not tried. */
function fieldChecks(e: Engine, sent: RequestSummary[], keyOf: (r: RequestSummary) => string) {
  const records = new Map<string, { key: string; host: string; path: string; user: string; missing: string[]; by: RequestSummary[]; stuck: { id: number; field: string } | null }>();
  for (const r of sent) {
    if (r.method !== 'GET' || !opened(r) || !r.identity) continue;
    const path = r.path.split('?')[0];
    const key = keyOf(r);
    if (records.has(key) || !parts(path).some((s) => ACCOUNT.test(s)) || !ownRecord(e, r)) continue;
    records.set(key, { key, host: `${r.host}:${r.port}`, path, user: r.identity, missing: [], by: [], stuck: null });
  }
  if (!records.size) return [];
  const tries = sent.filter((r) => r.source !== 'proxy' && !SAFE_METHODS.has(r.method) && answered(r) && records.has(keyOf(r)) && factsOf(e.store, r).privilege);
  for (const rec of records.values()) {
    rec.by = tries.filter((r) => keyOf(r) === rec.key);
    rec.stuck = stuckField(e, sent.filter((r) => r.path.split('?')[0] === rec.path && r.identity === rec.user && opened(r)), rec.by);
    rec.missing = ['PUT', 'PATCH'].filter((m) => !rec.by.some((r) => r.method === m));
  }
  return [...records.values()];
}

/** Checks a thorough run must make that the map cannot show as missing, because it lists only what was already found. */
export function skippedChecks(e: Engine, all?: RequestSummary[]): Skipped[] {
  const out: Skipped[] = [];
  const sent = all ?? e.store.allRequests().filter((r) => inScope(e.scope, `${r.scheme}://${r.host}:${r.port}${r.path}`));
  for (const host of new Set(sent.filter((r) => r.status !== null && r.status !== 404).map((r) => `${r.host}:${r.port}`))) {
    const guesses = new Set(sent.filter((r) => r.author.startsWith('agent:') && `${r.host}:${r.port}` === host && (r.source === 'bulk' || r.status === 404)).map((r) => endpointOf(r.path)));
    if (guesses.size < MIN_GUESSES) out.push({
      short: `hidden addresses on ${host} not looked for`,
      tell: `You have not looked for addresses that no page links to on ${host}. Run one Bulk Sender attack over at least ${MIN_GUESSES} likely paths built from the names this app already uses, signed in as a test user, and look into every one that answers differently.`,
    });
  }
  const { keyOf } = endpointKeys(e.store, e.scope);
  for (const rec of fieldChecks(e, sent, keyOf).filter((r) => r.missing.length).slice(0, 5)) out.push({
    short: `extra fields on ${rec.path} not tried`,
    tell: `As ${rec.user}, send ${rec.missing.join(' and ')} to ${rec.path} (${rec.host}) with one field they were not offered, such as role, then read the record again to see whether it stuck. If it did, record the claim on a lead and set the old value back.`,
  });
  return out;
}

const HOW: Record<Check, string> = {
  users: 'replay a request the owner made as the other test user with access_run, which also sends it signed out',
  signedOut: 'send it without a session',
  change: 'create a record as one test user with their marker in it, then send PUT, PATCH and DELETE to it as the other. If you cannot create one, send POST once to the address without the id, so that shows',
  input: 'put a quote and an HTML tag in each parameter named here',
  fields: 'send PUT and PATCH as the record\'s own user with a field such as role',
};

/**
 * What is left to do before a thorough run may be called finished, or null. The built-in agent is sent back with it,
 * and an outside agent sees it with the coverage and the report.
 */
export function unfinishedWork(e: Engine): { short: string[]; tell: string } | null {
  const open = openIdeas(e), rest = unfinishedChecks(e);
  if (!open.length) return rest;
  const n = `${open.length} suspicion${open.length === 1 ? '' : 's'} not tested`;
  return { short: [n, ...(rest?.short ?? [])], tell: ` Written down and not tested: ${open.slice(0, 20).map((i) => `${i.id} (${i.text.slice(0, 80)})`).join(', ')}. Test each with the cheapest thing that shows it, and settle it with ideas_settle.${rest?.tell ?? ''}` };
}
function unfinishedChecks(e: Engine): { short: string[]; tell: string } | null {
  const code = unfinishedResearch(e);
  if (!e.scope.include.length) return code;
  const areas = new Set(e.store.listAreas().map((a) => a.leadId));
  const g = graphOf(e.store, e.scope);
  const untested = g.endpoints.filter((x) => !x.leadIds.length && !x.requests).map((x) => x.path);
  const idle = g.leads.filter((l) => l.kind === 'lead' && l.status === 'idea' && !areas.has(l.id)).map((l) => `lead ${l.id} (${l.title})`);
  const c = coverageOf(e);
  const near = new Set(c.neighbours.map((n) => `${n.check} ${n.path}`));
  // Extra fields are named one by one among the skipped checks.
  const open = (Object.keys(CHECKS) as Check[]).filter((k) => k !== 'fields').map((check) => ({ check, paths: c.rows.filter((r) => r.checks[check].state === 'open' && !near.has(`${check} ${r.path}`)).map((r) => r.path) })).filter((x) => x.paths.length);
  const n = open.reduce((s, x) => s + x.paths.length, 0);
  const count = (k: number, one: string, many = `${one}s`) => `${k} ${k === 1 ? one : many}`;
  const short = [
    untested.length ? `${count(untested.length, 'endpoint')} with no lead` : '', idle.length ? `${count(idle.length, 'lead')} not tested` : '',
    near.size ? `${count(near.size, 'check')} next to a finding not made` : '', n ? `${count(n, 'other check')} not made` : '', ...c.skipped.map((s) => s.short), ...(code?.short ?? []),
  ].filter(Boolean);
  if (!short.length) return null;
  const takes = (p: string) => c.rows.find((r) => r.path === p)!.checks.input.why.replace(/^Takes |\.$/g, '');
  const list = (check: Check, paths: string[]) => `"${CHECKS[check]}" on ${paths.slice(0, 15).map((p) => (check === 'input' ? `${p} (${takes(p)})` : p)).join(', ')}${paths.length > 15 ? ` and ${paths.length - 15} more` : ''} (${HOW[check]})`;
  const nearText = [...new Set(c.neighbours.map((x) => x.findingId))].map((id) => {
    const mine = c.neighbours.filter((x) => x.findingId === id);
    return ` The problem in finding ${id} is often repeated next to it, so do these first: ${[...new Set(mine.map((x) => x.check))].map((k) => list(k, mine.filter((x) => x.check === k).map((x) => x.path))).join('; ')}.`;
  }).join('');
  return {
    short,
    tell: `${untested.length ? ` Endpoints with no lead: ${untested.slice(0, 40).join(', ')}.` : ''}${idle.length ? ` Leads with nothing sent: ${idle.slice(0, 20).join(', ')}.` : ''}${nearText}${n ? ` Checks not made yet: ${open.map((x) => list(x.check, x.paths)).join('; ')}.` : ''}${c.skipped.map((s) => ` ${s.tell}`).join('')}${code ? ` ${code.tell}` : ''}`.trim(),
  };
}

/** Under what conditions a lead was tested, so that "refused" is never read as more than it was: who asked, how, and what came back. */
export function conditionsOf(store: Store, leadId: number): string {
  const seen = new Map<string, Set<number>>();
  for (const r of store.listRequests({ leadId, limit: 2000 })) {
    if (r.status === null) continue;
    const who = `${r.method} ${r.identity === 'signed out' || (!r.identity && !factsOf(store, r).auth) ? 'signed out' : r.identity ? `as ${r.identity}` : 'with a session of its own'}`;
    seen.set(who, (seen.get(who) ?? new Set()).add(r.status));
  }
  return [...seen].slice(0, 8).map(([who, codes]) => `${who}: ${[...codes].sort().join('/')}`).join(', ');
}
