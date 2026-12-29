import type { Identity } from './types.js';
import type { Store } from './store.js';
import type { RawResponse } from './rawSender.js';
import { header, type ParsedRequest } from './httpText.js';

/**
 * Keeps agents from changing or deleting records that belong to someone. An agent may change what it created during
 * this work, and a test user's own record as that user. It may delete only what it created.
 * What a request acts on is read from its address and its top-level body fields, so a change named only inside a
 * GraphQL query, XML or a multipart body is not recognised.
 */

/** A record a request names: `/api/notes/201` is `note` 201. */
interface Named { kinds: string[]; id: string }

const DELETES = /^(delete|remove|destroy|purge|erase|wipe)$/;
const UPDATES = /^(update|edit|modify|change|cancel|disable|archive|close)$/;
const OTHER_VERBS = /^(create|add|new|get|save|set)$/;
/** Parts of an address that name no kind of record. */
const NO_KIND = /^(api|rest|v\d+)$/;
/** Addresses that take a file or make a copy. Their reply names the new record by its own kind. */
const BRINGS_IN = /^(upload|uploads|import|imports|duplicate|copy|clone)$/;
const LONG_ID = /^(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|(?=.*\d)[A-Za-z0-9_-]{24,})$/i;
const VERSION = /^(v\d+([.]\d+)*|\d{4}-\d{2}(-\d{2})?)$/i;
/** Words that are also likely names for a test user, and say nothing about whose record a path is. */
const COMMON = /^(users?|admins?|owner|other|me|test|guest|staff)$/i;

/** Kinds of record that are used through a token. */
const BY_TOKEN = /(^|-)(invitation|invite)$/;

const isId = (s: string) => !VERSION.test(s) && (LONG_ID.test(s) || /\d{2,}/.test(s) || /[-_.]\d+$/.test(s));
const words = (s: string) => s.replace(/\.(php|aspx?|jsp|do|json|cgi)$/i, '').replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
const verbOf = (s: string) => words(s)[0] ?? '';
/** `notes`, `note`, `createNote` and `delete-note` are all about a `note`. */
function kindOf(s: string): string {
  const w = words(s).filter((x) => !DELETES.test(x) && !UPDATES.test(x) && !OTHER_VERBS.test(x)).join('-');
  if (NO_KIND.test(w)) return '';
  return w.endsWith('ies') ? `${w.slice(0, -3)}y` : w.replace(/s$/, '');
}

interface Address { segs: string[]; query: [string, string][] }
/** Reads an address the way a server does, so `/notes/x/../201` and `/notes/%32%30%31` are both `/notes/201`. */
function addressOf(target: string): Address {
  let url: URL;
  try { url = new URL(target.startsWith('/') ? `http://x${target}` : target); } catch { return { segs: [], query: [] }; }
  const segs = url.pathname.split('/').map((s) => { try { return decodeURIComponent(s); } catch { return s; } }).filter(Boolean);
  return { segs, query: [...url.searchParams] };
}

function bodyFields(req: ParsedRequest): [string, string][] {
  if (!req.body.length || req.body.length > 100_000) return [];
  const text = req.body.toString('utf8');
  if (/^\s*\{/.test(text)) {
    try {
      return Object.entries(JSON.parse(text)).flatMap(([k, v]) => (Array.isArray(v) ? v : [v])
        .filter((x) => typeof x === 'string' || typeof x === 'number').map((x): [string, string] => [k, String(x)]));
    } catch { return []; }
  }
  return /x-www-form-urlencoded/i.test(header(req.headers, 'content-type') ?? '') ? [...new URLSearchParams(text)] : [];
}

/** The kind that stands last in a row of address parts. `/albums/user/1` is a user's album, not user 1. */
function lastKind(segs: string[]): string | undefined {
  const at = segs.map((s) => (isId(s) ? '' : kindOf(s))), i = at.findLastIndex(Boolean);
  if (i < 0) return undefined;
  return at[i] === 'user' && i > 0 && at[i - 1] && !/^(admin|manage|auth|account)$/.test(at[i - 1]) ? `${at[i - 1]}-user` : at[i];
}

/** The records an address names, by path and by query. `people` are other test users' names, for paths like /users/bob. */
function namedIn(a: Address, fields: [string, string][], people: string[] = []): Named[] {
  const out: Named[] = [];
  const last = lastKind(a.segs), kinds = [...new Set([...a.segs.filter((s) => !isId(s)).map(kindOf).filter((k) => k && !(k === 'user' && last?.endsWith('-user'))), ...(last ? [last] : [])])];
  a.segs.forEach((s, i) => {
    if (!isId(s) && !people.includes(s.toLowerCase())) return;
    const before = lastKind(a.segs.slice(0, i));
    out.push({ kinds: before ? [before] : [], id: s });
  });
  for (const [k, v] of fields) {
    // Only a field that says which record is meant. `owner: 2` or `user_id: 2` on another kind of record is a value being set.
    const about = /^(.+?)[_-]?(id|uuid|guid)s?$/i.exec(k)?.[1];
    if (v && (/^_?(id|uuid|guid)s?$/i.test(k) || (about && kinds.includes(kindOf(about))))) out.push({ kinds, id: v });
  }
  return out;
}

const same = (a: Named, b: Named) => a.id === b.id && a.kinds.some((k) => b.kinds.includes(k));

function effectOf(req: ParsedRequest, a: Address, body: [string, string][]): 'delete' | 'update' | null {
  const override = header(req.headers, 'x-http-method-override') ?? header(req.headers, 'x-method-override') ?? header(req.headers, 'x-http-method')
    ?? [...a.query, ...body].find(([k]) => k === '_method')?.[1];
  const sent = req.method.toUpperCase();
  const method = sent === 'POST' && override ? override.toUpperCase() : sent;
  const verbs = a.segs.map(verbOf);
  // An old-style link such as /delete.php?id=3 deletes on a GET.
  if (method === 'DELETE' || verbs.some((v) => DELETES.test(v))) return 'delete';
  if (method === 'PUT' || method === 'PATCH' || method === 'POST') return 'update';
  return null;
}

export class ChangeGuard {
  constructor(private store: () => Store, private identities: () => Record<string, Identity>, private hide: (text: string) => string) {}
  private created() { return this.store().kvGet<string[]>('created', []); }

  /** Why an agent may not send this, or null. `as` is the test user it is sent as, if any. */
  held(host: { host: string; port: number }, req: ParsedRequest, as: string | null): string | null {
    const a = addressOf(req.target);
    const body = bodyFields(req);
    const effect = effectOf(req, a, body);
    if (!effect) return null;
    const ids = this.identities();
    const people = Object.keys(ids).filter((n) => n !== as && !COMMON.test(n)).flatMap((n) => [n, ...ids[n].markers]).map((s) => s.toLowerCase());
    const method = req.method.toUpperCase();
    const inPath = namedIn(a, [], people);
    const verb = a.segs.some((s) => UPDATES.test(verbOf(s)));
    // An ordinary POST adds something: an id in its body is part of what is added. In its path it is the record acted on.
    const named = effect === 'update' && method === 'POST' && !verb ? inPath : namedIn(a, [...a.query, ...body], people);
    // Secrets are hidden before anything is cut short: half a token would no longer be recognised as one.
    const what = this.hide(`${method} ${a.segs.length ? `/${a.segs.join('/')}` : '/'}`).slice(0, 200);
    if (!named.length) {
      if (effect === 'update' || method === 'GET' || method === 'HEAD') return null;
      if (/^(sessions?|logout|sign-?out|tokens?)$/i.test(a.segs.at(-1) ?? '')) return null;
      return `Not sent: ${what} deletes something, and the request does not name a record created in this test. ${HOW}`;
    }
    const made = new Set(this.created());
    for (const n of named) {
      if (n.kinds.some((k) => made.has(keyOf(host, k, n.id)))) continue;
      if (effect === 'update' && as && ids[as] && this.owns(host, as, n)) continue;
      return `Not sent: ${what} would ${effect === 'delete' ? 'delete' : 'change'} ${n.kinds.at(-1) ?? 'record'} ${this.hide(n.id).slice(0, 60)}, which was not created in this test${effect === 'delete' ? '' : as && ids[as] ? `, and no recorded reply shows it is ${as}'s own: read it as ${as} first, in a reply that holds one of their markers (${ids[as].markers.map((m) => JSON.stringify(this.hide(m))).join(', ') || 'none is set'}) and nobody else's` : ', and the request is not sent as a test user'}. ${HOW}`;
    }
    return null;
  }

  /** True when this user read the record and the reply holds one of their own markers and nobody else's. */
  private owns(at: { host: string; port: number }, user: string, n: Named): boolean {
    const ids = this.identities();
    const mine = ids[user].markers.filter((m) => m.length >= 3);
    const others = Object.entries(ids).filter(([k]) => k !== user).flatMap(([, i]) => i.markers).filter((m) => m.length >= 3 && !mine.includes(m));
    if (!mine.length) return false;
    const store = this.store();
    return store.listRequests({ identity: user, host: at.host, method: 'GET', limit: 2000 }).some((s) => {
      if (s.port !== at.port || s.status === null || s.status < 200 || s.status > 299) return false;
      const a = addressOf(s.path);
      const last = namedIn(a, a.query).at(-1);
      if (!last || !last.kinds.some((k) => n.kinds.includes(k))) return false;
      const text = store.getRequest(s.id)?.respBody.toString('utf8') ?? '';
      // A record can have a second name, such as the hash of a photo. The reply about the record itself says so.
      if (last.id !== n.id && !text.includes(n.id)) return false;
      if (last.id !== n.id) { try { const o = JSON.parse(text); if (!Object.entries(o).some(([k, v]) => v === n.id && /^(_?id|uuid|guid|slug|hash|\w+_hash)$/i.test(k))) return false; } catch { return false; } }
      return mine.some((m) => text.includes(m)) && !others.some((m) => text.includes(m));
    });
  }

  /** Remembers what an agent's request created, from the id or address in the reply. */
  note(host: { host: string; port: number }, req: ParsedRequest, res: Pick<RawResponse, 'status' | 'headers' | 'body'>) {
    if (req.method.toUpperCase() !== 'POST' || res.status === null || res.status < 200 || res.status > 399) return;
    const a = addressOf(req.target);
    const fields = bodyFields(req), kind = lastKind(a.segs);
    if (effectOf(req, a, fields) !== 'update' || !kind) return;
    // `POST /albums/edit` with 201 and no id in the request made something, whatever the address is called.
    if (a.segs.some((s) => UPDATES.test(verbOf(s))) && !(res.status === 201 && !namedIn(a, [...a.query, ...fields]).length)) return;
    const path = new Set([kind, ...a.segs.filter((s) => !isId(s)).map(kindOf).filter(Boolean)]), brings = a.segs.some((s) => BRINGS_IN.test(verbOf(s)));
    const ids: string[] = [], others: [string, string][] = [];
    const to = header(res.headers, 'location');
    if (to) { const l = addressOf(to.startsWith('/') || /^https?:/i.test(to) ? to : `/${to}`); const last = namedIn(l, l.query).at(-1); if (last?.kinds.includes(kind)) ids.push(last.id); }
    if (res.status < 300 && res.body.length < 1_000_000) {
      try {
        const o = JSON.parse(res.body.toString('utf8'));
        // The new record itself, or wrapped once: {"note": {...}}, {"data": {...}}. Never a list, which may hold other people's.
        const at = [o, ...Object.entries(o ?? {}).filter(([k]) => kindOf(k) === kind || /^(data|result|item|record)$/i.test(k)).map(([, v]) => v)];
        for (const r of at) if (r && typeof r === 'object' && !Array.isArray(r)) for (const [k, v] of Object.entries(r)) {
          const about = /^(.+?)[_-]?(id|uuid|guid)$/i.exec(k)?.[1];
          if ((typeof v === 'string' || typeof v === 'number') && (/^_?(id|uuid|guid)$/i.test(k) || (about && kindOf(about) === kind))) ids.push(String(v));
          // `POST /stacks/manual` answers with a `stack_id`, and an upload with the id of what it became.
          else if ((typeof v === 'string' || typeof v === 'number') && about && (path.has(kindOf(about)) || (brings && LONG_ID.test(String(v))))) others.push([kindOf(about), String(v)]);
          // An invitation is accepted with its token, not its id. Only the token in the reply that created it counts.
          else if (typeof v === 'string' && v.length >= 16 && BY_TOKEN.test(kind) && /^(token|code)$/i.test(k)) ids.push(v);
        }
        // `POST /entities/1/attachments` may answer with the entity and its list. The one record in it that no reply had before is the new one.
        const list = Object.entries(o ?? {}).find(([k, v]) => kindOf(k) === kind && Array.isArray(v))?.[1] as unknown[] | undefined;
        const added = (list ?? []).map((r) => String((r as { id?: unknown } | null)?.id ?? '')).filter((id) => LONG_ID.test(id) && !this.store().listRequests({ host: host.host, limit: 2000 }).slice(1).some((s) => s.port === host.port && !!this.store().getRequest(s.id)?.respBody.includes(id)));
        if (added.length === 1) ids.push(added[0]);
      } catch { /* not JSON */ }
    }
    // An id the request named, or that was already read, was there before.
    const said = new Set([...a.segs, ...a.query.map(([, v]) => v), ...bodyFields(req).map(([, v]) => v)]);
    const store = this.store();
    const known = (id: string, k = kind) => store.listRequests({ host: host.host, method: 'GET', limit: 2000 }).some((s) => {
      if (s.port !== host.port || s.status === null || s.status < 200 || s.status > 299) return false;
      const g = addressOf(s.path);
      return namedIn(g, g.query).some((n) => same(n, { kinds: [k], id }));
    });
    // An id of another kind counts only when no earlier reply has it: a comment also names the post it belongs to.
    const seen = (id: string) => store.listRequests({ host: host.host, limit: 2000 }).slice(1).some((s) => s.port === host.port && !!store.getRequest(s.id)?.respBody.includes(id));
    const fresh = [...[...new Set(ids)].filter((id) => id && !said.has(id) && !known(id)).map((id) => keyOf(host, kind, id)),
      ...others.filter(([k, id]) => id && !said.has(id) && !known(id, k) && !seen(id)).map(([k, id]) => keyOf(host, k, id))];
    if (fresh.length) store.kvSet('created', [...new Set([...this.created(), ...fresh])].slice(-5000));
  }
}

const keyOf = (h: { host: string; port: number }, kind: string, id: string) => `${h.host}:${h.port} ${kind} ${id}`;
const HOW = 'Do not try it another way. To test whether one user can change or delete another\'s record, create one as the first test user and use that. To test extra fields on a test user\'s own record, read the record as that user first, with their marker (such as their email) set. The tester can send this from Request Sender, or allow such changes in Settings.';
