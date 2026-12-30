import type { Recipe } from './native/recipe.js';
import type { Crash, Frame } from './native/crash.js';
import type { Altered } from './native/copies.js';
import type { FuzzStats, Reached } from './native/sandbox.js';
import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import type {
  Approval, BulkAttack, BulkResult, Finding, HeaderPairs, Lead, LogEntry, Outcome, RequestRecord, RequestSummary, SenderTab, Source, Target,
} from './types.js';
import { header, looksText } from './httpText.js';

const SCHEMA = `
PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS bodies (hash TEXT PRIMARY KEY, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS requests (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, source TEXT NOT NULL, author TEXT NOT NULL, reason TEXT,
  identity TEXT, method TEXT NOT NULL, scheme TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
  path TEXT NOT NULL, req_headers TEXT NOT NULL, req_body TEXT, raw_request TEXT,
  status INTEGER, resp_headers TEXT, resp_body TEXT, resp_length INTEGER, mime TEXT, duration_ms INTEGER, error TEXT
);
CREATE INDEX IF NOT EXISTS requests_host ON requests(host, path);
CREATE VIRTUAL TABLE IF NOT EXISTS requests_fts USING fts5(url, req, resp, tokenize = 'trigram');
CREATE TABLE IF NOT EXISTS ws_messages (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, stream TEXT NOT NULL, direction TEXT NOT NULL, binary INTEGER NOT NULL, data BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS action_log (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, author TEXT NOT NULL, action TEXT NOT NULL, tool TEXT NOT NULL,
  params TEXT, reason TEXT, outcome TEXT NOT NULL, detail TEXT, approval_id INTEGER, undo TEXT, undone INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS approvals (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, author TEXT NOT NULL, action TEXT NOT NULL, params TEXT NOT NULL,
  reason TEXT, why TEXT NOT NULL, status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, author TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL,
  status TEXT NOT NULL, proof TEXT NOT NULL, evidence TEXT NOT NULL, request_ids TEXT NOT NULL, agent_opinion TEXT
);
CREATE TABLE IF NOT EXISTS sender_tabs (
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, grp TEXT, target TEXT NOT NULL, raw TEXT NOT NULL, author TEXT NOT NULL,
  pins TEXT NOT NULL DEFAULT '[]', changed TEXT NOT NULL DEFAULT '[]', last_request_id INTEGER
);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS leads (
  id INTEGER PRIMARY KEY, parent_id INTEGER, kind TEXT NOT NULL, title TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', author TEXT NOT NULL,
  stop_reason TEXT, placed_by_tester INTEGER NOT NULL DEFAULT 0, pos REAL NOT NULL DEFAULT 0, ts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS bulk_attacks (
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, target TEXT NOT NULL, raw TEXT NOT NULL, type TEXT NOT NULL, payload_sets TEXT NOT NULL,
  rate REAL NOT NULL, match TEXT NOT NULL, author TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'draft', total INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS bulk_results (
  attack_id INTEGER NOT NULL, idx INTEGER NOT NULL, payloads TEXT NOT NULL, request_id INTEGER, status INTEGER, length INTEGER, ms INTEGER,
  matches TEXT NOT NULL, error TEXT, PRIMARY KEY (attack_id, idx)
);
CREATE TABLE IF NOT EXISTS secrets (placeholder TEXT PRIMARY KEY, value TEXT NOT NULL);
`;

export interface NativeBuild { id: number; ts: number; author: string; source: string; recipe: Recipe; status: 'running' | 'ok' | 'failed'; why: string; log: string; image: string | null; ended: number | null; leadId: number | null; /** Files the build changed, or changed copies it made. */ altered: Altered }
export interface NativeFuzz { id: number; ts: number; author: string; source: string; buildId: number; program: string; minutes: number; status: 'running' | 'done' | 'failed'; why: string; stats: FuzzStats | null; log: string; crashIds: number[]; ended: number | null; leadId: number | null; roundId: number | null }
export interface NativeCrash { id: number; ts: number; author: string; source: string; buildId: number; program: string; inputHash: string | null; inputLength: number; key: string; type: string; access: string | null; at: Frame | null; trace: string; verdict: string; why: string; runs: number; findingId: number | null; leadId: number | null; rejected: string | null; roundId: number | null }
/** A part of the code to research. It belongs to the lead with the same id, which holds its title, its place in the graph and whether it is closed. */
export interface CodeArea { leadId: number; source: string; file: string; fn: string | null; reach: string; priority: 'high' | 'medium' | 'low' }
/** One pass over an area: a question, and what came of it. */
export interface Round { id: number; leadId: number; n: number; ts: number; author: string; question: string; read: string[]; learned: string | null; untried: string | null; ended: number | null; closed: boolean; replays: number }

const FTS_BODY_LIMIT = 64 * 1024;

export interface NewRequest {
  source: Source; author: string; reason?: string | null; identity?: string | null; leadId?: number | null;
  method: string; target: Target; path: string; reqHeaders: HeaderPairs; reqBody: Buffer; rawRequest?: Buffer | null;
}
export interface NewResponse {
  status: number | null; respHeaders: HeaderPairs; respBody: Buffer; durationMs: number; error?: string | null;
}
export interface TrafficFilter {
  search?: string; host?: string; method?: string; status?: number; author?: string; source?: Source;
  identity?: string; limit?: number; beforeId?: number; leadId?: number;
}

const SUMMARY_COLS = `id, ts, source, author, reason, identity, method, scheme, host, port, path, status,
  resp_length AS respLength, mime, duration_ms AS durationMs, error, lead_id AS leadId`;

export class Store {
  readonly db: DatabaseSync;
  constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec(SCHEMA);
    this.db.exec(`CREATE TABLE IF NOT EXISTS callbacks (token TEXT PRIMARY KEY, ts INTEGER NOT NULL, note TEXT NOT NULL, author TEXT NOT NULL, lead_id INTEGER);
      CREATE TABLE IF NOT EXISTS callback_hits (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, token TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, remote TEXT NOT NULL, headers TEXT NOT NULL, body TEXT NOT NULL);`);
    // Columns added after the first release. Older project files gain them on open.
    const gain = (columns: string[][]) => { for (const [table, column] of columns) {
      const have = (this.db.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[]).some((c) => c.name === column.split(' ')[0]);
      if (!have) this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${column}`);
    } };
    gain([['requests', 'lead_id INTEGER'], ['action_log', 'lead_id INTEGER'], ['findings', 'lead_id INTEGER'], ['leads', 'endpoint TEXT'], ['leads', 'claim TEXT'], ['callbacks', 'serve TEXT'], ['callbacks', 'content_type TEXT']]);
    this.db.exec('CREATE INDEX IF NOT EXISTS requests_lead ON requests(lead_id)');
    this.db.exec(`CREATE TABLE IF NOT EXISTS native_builds (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, author TEXT NOT NULL, source TEXT NOT NULL, recipe TEXT NOT NULL, status TEXT NOT NULL, why TEXT NOT NULL DEFAULT '', log TEXT NOT NULL DEFAULT '', image TEXT, ended INTEGER, lead_id INTEGER);
      CREATE TABLE IF NOT EXISTS native_crashes (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, author TEXT NOT NULL, source TEXT NOT NULL, build_id INTEGER NOT NULL, program TEXT NOT NULL, input TEXT, input_length INTEGER NOT NULL, key TEXT NOT NULL, type TEXT NOT NULL, access TEXT, at TEXT, trace TEXT NOT NULL, verdict TEXT NOT NULL, why TEXT NOT NULL, runs INTEGER NOT NULL, finding_id INTEGER, lead_id INTEGER, rejected TEXT);
      CREATE TABLE IF NOT EXISTS native_fuzz (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, author TEXT NOT NULL, source TEXT NOT NULL, build_id INTEGER NOT NULL, program TEXT NOT NULL, minutes REAL NOT NULL, status TEXT NOT NULL, why TEXT NOT NULL DEFAULT '', stats TEXT, log TEXT NOT NULL DEFAULT '', crashes TEXT NOT NULL DEFAULT '[]', corpus TEXT, ended INTEGER, lead_id INTEGER);
      CREATE TABLE IF NOT EXISTS code_areas (lead_id INTEGER PRIMARY KEY, source TEXT NOT NULL, file TEXT NOT NULL, fn TEXT, reach TEXT NOT NULL, priority TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS research_rounds (id INTEGER PRIMARY KEY, lead_id INTEGER NOT NULL, n INTEGER NOT NULL, ts INTEGER NOT NULL, author TEXT NOT NULL, question TEXT NOT NULL, read TEXT NOT NULL DEFAULT '[]', learned TEXT, untried TEXT, ended INTEGER, closed INTEGER NOT NULL DEFAULT 0, replays INTEGER NOT NULL DEFAULT 0);
      UPDATE native_fuzz SET status = 'failed', why = 'Delicti was closed while this was running.' WHERE status = 'running';
      UPDATE native_builds SET status = 'failed', why = 'Delicti was closed while this was running.' WHERE status = 'running';`);
    gain([['native_fuzz', 'round_id INTEGER'], ['native_fuzz', 'reached TEXT'], ['native_crashes', 'round_id INTEGER'], ['native_builds', 'altered TEXT']]);
    this.db.exec('CREATE TABLE IF NOT EXISTS native_reached (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, source TEXT NOT NULL, reached TEXT NOT NULL)');
    // Nothing runs across a restart: a Bulk Sender run the app was closed on is stopped, not running.
    this.db.exec("UPDATE bulk_attacks SET status = 'stopped' WHERE status = 'running'");
  }
  close() { this.db.close(); }

  // --- key/value settings
  kvGet<T>(key: string, def: T): T {
    const row = this.db.prepare('SELECT value FROM kv WHERE key = ?').get(key) as { value: string } | undefined;
    return row ? (JSON.parse(row.value) as T) : def;
  }
  kvSet(key: string, value: unknown) {
    this.db.prepare('INSERT INTO kv(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
      .run(key, JSON.stringify(value));
  }

  // --- bodies, stored once by hash
  private putBody(buf: Buffer | null | undefined): string | null {
    if (!buf || buf.length === 0) return null;
    const hash = createHash('sha256').update(buf).digest('hex');
    this.db.prepare('INSERT OR IGNORE INTO bodies(hash, data) VALUES(?, ?)').run(hash, buf);
    return hash;
  }
  private getBody(hash: string | null): Buffer {
    if (!hash) return Buffer.alloc(0);
    const row = this.db.prepare('SELECT data FROM bodies WHERE hash = ?').get(hash) as { data: Uint8Array } | undefined;
    return row ? Buffer.from(row.data) : Buffer.alloc(0);
  }

  // --- requests
  insertRequest(r: NewRequest): number {
    const res = this.db.prepare(
      `INSERT INTO requests(ts, source, author, reason, identity, method, scheme, host, port, path, req_headers, req_body, raw_request, lead_id)
       VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(Date.now(), r.source, r.author, r.reason ?? null, r.identity ?? null, r.method, r.target.scheme, r.target.host,
      r.target.port, r.path, JSON.stringify(r.reqHeaders), this.putBody(r.reqBody), this.putBody(r.rawRequest), r.leadId ?? null);
    const id = Number(res.lastInsertRowid);
    const reqText = r.reqHeaders.map(([k, v]) => `${k}: ${v}`).join('\n') + '\n' + this.ftsBody(r.reqBody, header(r.reqHeaders, 'content-type'));
    this.db.prepare('INSERT INTO requests_fts(rowid, url, req, resp) VALUES(?, ?, ?, ?)')
      .run(id, `${r.method} ${r.target.scheme}://${r.target.host}${r.path}`, reqText, '');
    return id;
  }
  private ftsBody(body: Buffer, mime?: string | null): string {
    return body.length && looksText(body, mime) ? body.subarray(0, FTS_BODY_LIMIT).toString('utf8') : '';
  }
  setResponse(id: number, r: NewResponse) {
    const mime = (header(r.respHeaders, 'content-type') ?? '').split(';')[0].trim() || null;
    this.db.prepare(
      `UPDATE requests SET status = ?, resp_headers = ?, resp_body = ?, resp_length = ?, mime = ?, duration_ms = ?, error = ? WHERE id = ?`,
    ).run(r.status, JSON.stringify(r.respHeaders), this.putBody(r.respBody), r.respBody.length, mime, Math.round(r.durationMs), r.error ?? null, id);
    const text = r.respHeaders.map(([k, v]) => `${k}: ${v}`).join('\n') + '\n' + this.ftsBody(r.respBody, mime);
    this.db.prepare('UPDATE requests_fts SET resp = ? WHERE rowid = ?').run(text, id);
  }
  getRequest(id: number): RequestRecord | null {
    const row = this.db.prepare(
      `SELECT ${SUMMARY_COLS}, req_headers, req_body, resp_headers, resp_body, raw_request FROM requests WHERE id = ?`,
    ).get(id) as any;
    if (!row) return null;
    const { req_headers, req_body, resp_headers, resp_body, raw_request, ...summary } = row;
    return {
      ...summary,
      reqHeaders: JSON.parse(req_headers), reqBody: this.getBody(req_body),
      respHeaders: resp_headers ? JSON.parse(resp_headers) : [], respBody: this.getBody(resp_body),
      rawRequest: raw_request ? this.getBody(raw_request) : null,
    };
  }
  listRequests(f: TrafficFilter = {}): RequestSummary[] {
    const where: string[] = [];
    const args: (string | number)[] = [];
    if (f.search) {
      if (f.search.length >= 3) {
        where.push('id IN (SELECT rowid FROM requests_fts WHERE requests_fts MATCH ?)');
        args.push('"' + f.search.replace(/"/g, '""') + '"');
      } else {
        where.push("(host || path) LIKE ? ESCAPE '\\'");
        args.push('%' + f.search.replace(/[\\%_]/g, '\\$&') + '%');
      }
    }
    if (f.host) { where.push('host = ?'); args.push(f.host); }
    if (f.method) { where.push('method = ?'); args.push(f.method.toUpperCase()); }
    if (f.status) { where.push('status = ?'); args.push(f.status); }
    if (f.source) { where.push('source = ?'); args.push(f.source); }
    if (f.identity) { where.push('identity = ?'); args.push(f.identity); }
    if (f.author) {
      if (f.author === 'agent') where.push("author LIKE 'agent:%'");
      else { where.push('author = ?'); args.push(f.author); }
    }
    if (f.beforeId) { where.push('id < ?'); args.push(f.beforeId); }
    if (f.leadId) { where.push('lead_id = ?'); args.push(f.leadId); }
    const sql = `SELECT ${SUMMARY_COLS} FROM requests ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY id DESC LIMIT ?`;
    return this.db.prepare(sql).all(...args, Math.min(f.limit ?? 200, 2000)) as unknown as RequestSummary[];
  }
  /** Every request, oldest first, without headers or bodies. */
  allRequests(): RequestSummary[] {
    return this.db.prepare(`SELECT ${SUMMARY_COLS} FROM requests ORDER BY id`).all() as unknown as RequestSummary[];
  }
  siteMap(): { scheme: string; host: string; port: number; path: string; methods: string; count: number; statuses: string }[] {
    return this.db.prepare(
      `SELECT scheme, host, port, CASE WHEN instr(path, '?') > 0 THEN substr(path, 1, instr(path, '?') - 1) ELSE path END AS path,
        group_concat(DISTINCT method) AS methods, count(*) AS count, group_concat(DISTINCT status) AS statuses
       FROM requests GROUP BY scheme, host, port, 4 ORDER BY host, 4`,
    ).all() as any;
  }

  addWsMessage(stream: string, direction: 'sent' | 'received', binary: boolean, data: Buffer) {
    this.db.prepare('INSERT INTO ws_messages(ts, stream, direction, binary, data) VALUES(?, ?, ?, ?, ?)')
      .run(Date.now(), stream, direction, binary ? 1 : 0, data);
  }
  listWsMessages(limit = 200) {
    return (this.db.prepare('SELECT id, ts, stream, direction, binary, data FROM ws_messages ORDER BY id DESC LIMIT ?').all(limit) as any[])
      .map((r) => ({ ...r, binary: !!r.binary, data: r.binary ? Buffer.from(r.data).toString('base64') : Buffer.from(r.data).toString('utf8') }));
  }

  // --- action log
  log(e: { author: string; action: string; tool: string; params: unknown; reason?: string | null; outcome: Outcome;
    detail?: string | null; approvalId?: number | null; undo?: unknown; leadId?: number | null }): number {
    const res = this.db.prepare(
      'INSERT INTO action_log(ts, author, action, tool, params, reason, outcome, detail, approval_id, undo, lead_id) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
    ).run(Date.now(), e.author, e.action, e.tool, JSON.stringify(e.params ?? null), e.reason ?? null, e.outcome, e.detail ?? null,
      e.approvalId ?? null, e.undo === undefined ? null : JSON.stringify(e.undo), e.leadId ?? null);
    return Number(res.lastInsertRowid);
  }
  private logRow = (r: any): LogEntry => ({
    id: r.id, ts: r.ts, author: r.author, action: r.action, tool: r.tool, params: JSON.parse(r.params ?? 'null'), reason: r.reason,
    outcome: r.outcome, detail: r.detail, approvalId: r.approval_id, undoable: r.undo !== null && !r.undone, undone: !!r.undone, leadId: r.lead_id ?? null,
  });
  listLog(f: { author?: string; afterId?: number; limit?: number; mutatingOnly?: boolean } = {}): LogEntry[] {
    const where: string[] = [];
    const args: (string | number)[] = [];
    if (f.author === 'agent') where.push("author LIKE 'agent:%'");
    else if (f.author) { where.push('author = ?'); args.push(f.author); }
    if (f.afterId) { where.push('id > ?'); args.push(f.afterId); }
    const sql = `SELECT * FROM action_log ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY id DESC LIMIT ?`;
    return (this.db.prepare(sql).all(...args, f.limit ?? 200) as any[]).map(this.logRow);
  }
  lastLogId(): number {
    return ((this.db.prepare('SELECT max(id) AS m FROM action_log').get() as any).m as number) ?? 0;
  }
  getUndo(id: number): { entry: LogEntry; undo: any } | null {
    const r = this.db.prepare('SELECT * FROM action_log WHERE id = ?').get(id) as any;
    return r ? { entry: this.logRow(r), undo: r.undo ? JSON.parse(r.undo) : null } : null;
  }
  markUndone(id: number) { this.db.prepare('UPDATE action_log SET undone = 1 WHERE id = ?').run(id); }

  // --- approvals
  createApproval(a: Omit<Approval, 'id' | 'ts' | 'status'>): number {
    return Number(this.db.prepare('INSERT INTO approvals(ts, author, action, params, reason, why, status) VALUES(?, ?, ?, ?, ?, ?, ?)')
      .run(Date.now(), a.author, a.action, JSON.stringify(a.params), a.reason ?? null, a.why, 'pending').lastInsertRowid);
  }
  getApproval(id: number): Approval | null {
    const r = this.db.prepare('SELECT * FROM approvals WHERE id = ?').get(id) as any;
    return r ? { ...r, params: JSON.parse(r.params) } : null;
  }
  setApprovalStatus(id: number, status: Approval['status']) {
    this.db.prepare('UPDATE approvals SET status = ? WHERE id = ?').run(status, id);
  }
  listApprovals(status?: string): Approval[] {
    const rows = status
      ? this.db.prepare('SELECT * FROM approvals WHERE status = ? ORDER BY id DESC LIMIT 200').all(status)
      : this.db.prepare('SELECT * FROM approvals ORDER BY id DESC LIMIT 200').all();
    return (rows as any[]).map((r) => ({ ...r, params: JSON.parse(r.params) }));
  }

  // --- C and C++ builds and crashes
  private buildRow = (r: any): NativeBuild => ({ id: r.id, ts: r.ts, author: r.author, source: r.source, recipe: JSON.parse(r.recipe), status: r.status, why: r.why, log: r.log, image: r.image, ended: r.ended, leadId: r.lead_id, altered: r.altered ? JSON.parse(r.altered) : {} });
  addBuild(b: { author: string; source: string; recipe: Recipe; leadId: number | null }): number {
    return Number(this.db.prepare("INSERT INTO native_builds(ts, author, source, recipe, status, lead_id) VALUES(?, ?, ?, ?, 'running', ?)").run(Date.now(), b.author, b.source, JSON.stringify(b.recipe), b.leadId).lastInsertRowid);
  }
  endBuild(id: number, b: { status: 'ok' | 'failed'; why: string; log: string; image: string | null; altered?: Altered }) {
    this.db.prepare('UPDATE native_builds SET status = ?, why = ?, log = ?, image = ?, altered = ?, ended = ? WHERE id = ?').run(b.status, b.why, b.log, b.image, JSON.stringify(b.altered ?? {}), Date.now(), id);
  }
  setBuildRecipe(id: number, recipe: Recipe) { this.db.prepare('UPDATE native_builds SET recipe = ? WHERE id = ?').run(JSON.stringify(recipe), id); }
  dropImage(id: number) { this.db.prepare('UPDATE native_builds SET image = NULL WHERE id = ?').run(id); }
  listBuilds(): NativeBuild[] { return (this.db.prepare('SELECT * FROM native_builds ORDER BY id DESC LIMIT 200').all() as any[]).map(this.buildRow); }
  getBuild(id: number): NativeBuild | null { const r = this.db.prepare('SELECT * FROM native_builds WHERE id = ?').get(id); return r ? this.buildRow(r) : null; }
  private fuzzRow = (r: any): NativeFuzz => ({ id: r.id, ts: r.ts, author: r.author, source: r.source, buildId: r.build_id, program: r.program, minutes: r.minutes, status: r.status, why: r.why, stats: r.stats ? JSON.parse(r.stats) : null, log: r.log, crashIds: JSON.parse(r.crashes), ended: r.ended, leadId: r.lead_id, roundId: r.round_id });
  addFuzz(f: { author: string; source: string; buildId: number; program: string; minutes: number; leadId: number | null; roundId: number | null }): number {
    return Number(this.db.prepare("INSERT INTO native_fuzz(ts, author, source, build_id, program, minutes, status, lead_id, round_id) VALUES(?, ?, ?, ?, ?, ?, 'running', ?, ?)").run(Date.now(), f.author, f.source, f.buildId, f.program, f.minutes, f.leadId, f.roundId).lastInsertRowid);
  }
  fuzzStats(id: number, stats: FuzzStats) { this.db.prepare('UPDATE native_fuzz SET stats = ? WHERE id = ?').run(JSON.stringify(stats), id); }
  endFuzz(id: number, f: { status: 'done' | 'failed'; why: string; stats: FuzzStats | null; log: string; crashIds: number[]; corpus: Buffer[]; reached?: Reached[] | null }) {
    const corpus = f.corpus.length ? this.putBody(Buffer.from(JSON.stringify(f.corpus.map((b) => b.toString('base64'))))) : null;
    this.db.prepare('UPDATE native_fuzz SET status = ?, why = ?, stats = COALESCE(?, stats), log = ?, crashes = ?, corpus = ?, reached = ?, ended = ? WHERE id = ?').run(f.status, f.why, f.stats ? JSON.stringify(f.stats) : null, f.log, JSON.stringify(f.crashIds), corpus, f.reached?.length ? this.putBody(Buffer.from(JSON.stringify(f.reached))) : null, Date.now(), id);
  }
  listFuzz(limit = 200): NativeFuzz[] { return (this.db.prepare('SELECT * FROM native_fuzz ORDER BY id DESC LIMIT ?').all(limit) as any[]).map(this.fuzzRow); }
  /** Which functions each of the latest runs on a source reached. One id: only that run. */
  reachedBy(source: string, id?: number): Reached[][] {
    const rows = this.db.prepare(`SELECT reached FROM native_fuzz WHERE source = ? AND reached IS NOT NULL${id ? ' AND id = ?' : ''} ORDER BY id DESC LIMIT 60`).all(...(id ? [source, id] : [source])) as { reached: string }[];
    if (!id) rows.push(...(this.db.prepare('SELECT reached FROM native_reached WHERE source = ? ORDER BY id DESC LIMIT 60').all(source) as { reached: string }[]));
    return [...new Set(rows.map((r) => r.reached))].map((h) => JSON.parse(this.getBody(h).toString('utf8')));
  }
  /** What replayed inputs reached. */
  addReached(source: string, reached: Reached[]) { this.db.prepare('INSERT INTO native_reached(ts, source, reached) VALUES(?, ?, ?)').run(Date.now(), source, this.putBody(Buffer.from(JSON.stringify(reached)))); }
  getFuzz(id: number): NativeFuzz | null { const r = this.db.prepare('SELECT * FROM native_fuzz WHERE id = ?').get(id); return r ? this.fuzzRow(r) : null; }
  /** The inputs the last run on this program ended with, so that the next one goes on from there. */
  lastCorpus(source: string, program: string): Buffer[] {
    const r = this.db.prepare('SELECT corpus FROM native_fuzz WHERE source = ? AND program = ? AND corpus IS NOT NULL ORDER BY id DESC LIMIT 1').get(source, program) as { corpus: string } | undefined;
    return r ? (JSON.parse(this.getBody(r.corpus).toString('utf8')) as string[]).map((x) => Buffer.from(x, 'base64')) : [];
  }
  private crashRow = (r: any): NativeCrash => ({ id: r.id, ts: r.ts, author: r.author, source: r.source, buildId: r.build_id, program: r.program, inputHash: r.input, inputLength: r.input_length, key: r.key, type: r.type, access: r.access, at: r.at ? JSON.parse(r.at) : null, trace: r.trace, verdict: r.verdict, why: r.why, runs: r.runs, findingId: r.finding_id, leadId: r.lead_id, rejected: r.rejected, roundId: r.round_id });
  addCrash(c: { author: string; source: string; buildId: number; program: string; input: Buffer; crash: Crash; verdict: string; why: string; runs: number; leadId: number | null; roundId: number | null }): number {
    return Number(this.db.prepare('INSERT INTO native_crashes(ts, author, source, build_id, program, input, input_length, key, type, access, at, trace, verdict, why, runs, lead_id, round_id) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(Date.now(), c.author, c.source, c.buildId, c.program, this.putBody(c.input), c.input.length, c.crash.key, c.crash.type, c.crash.access, c.crash.at ? JSON.stringify(c.crash.at) : null, c.crash.trace, c.verdict, c.why, c.runs, c.leadId, c.roundId).lastInsertRowid);
  }
  listCrashes(): NativeCrash[] { return (this.db.prepare('SELECT * FROM native_crashes ORDER BY id DESC LIMIT 500').all() as any[]).map(this.crashRow); }
  getCrash(id: number): NativeCrash | null { const r = this.db.prepare('SELECT * FROM native_crashes WHERE id = ?').get(id); return r ? this.crashRow(r) : null; }
  crashInput(id: number): Buffer { return this.getBody((this.db.prepare('SELECT input FROM native_crashes WHERE id = ?').get(id) as { input: string | null } | undefined)?.input ?? null); }
  setCrashFinding(id: number, findingId: number | null) { this.db.prepare('UPDATE native_crashes SET finding_id = ? WHERE id = ?').run(findingId, id); }
  /** Moves crashes to the finding they have the same cause as. A finding nobody confirmed goes when its last crash does. */
  moveCrashes(ids: number[], findingId: number) {
    for (const id of ids) {
      const from = this.getCrash(id)?.findingId;
      this.setCrashFinding(id, findingId);
      if (from && from !== findingId && !this.db.prepare('SELECT 1 FROM native_crashes WHERE finding_id = ?').get(from)) this.db.prepare("DELETE FROM findings WHERE id = ? AND kind = 'crash' AND status = 'needs_review'").run(from);
    }
  }
  /** Points a finding at a better crash of the same problem, before anybody reviewed it. */
  setCrashProof(findingId: number, title: string, proof: string, evidence: unknown) { this.db.prepare("UPDATE findings SET title = ?, proof = ?, evidence = ? WHERE id = ? AND kind = 'crash' AND status = 'needs_review'").run(title, proof, JSON.stringify(evidence), findingId); }
  /** Only the tester's review gets here. */
  confirmCrash(findingId: number, proof: string, evidence: unknown) { this.db.prepare("UPDATE findings SET status = 'confirmed', proof = ?, evidence = ? WHERE id = ? AND kind IN ('crash', 'shown')").run(proof, JSON.stringify(evidence), findingId); }
  /** Rejected by the tester. */
  dropShown(findingId: number) { this.db.prepare("DELETE FROM findings WHERE id = ? AND kind = 'shown' AND status = 'needs_review'").run(findingId); }
  /** The finding goes and the crash stays, with the reason, so the same one is not raised again. */
  rejectCrash(findingId: number, why: string) {
    this.db.prepare('UPDATE native_crashes SET rejected = ?, finding_id = NULL WHERE finding_id = ?').run(why, findingId);
    this.db.prepare("DELETE FROM findings WHERE id = ? AND kind = 'crash' AND status = 'needs_review'").run(findingId);
  }

  // --- findings
  addFinding(f: Omit<Finding, 'id' | 'ts' | 'agentOpinion'>): number {
    // A number is never given twice, also after a finding was merged into another: reports and notes name it.
    const id = Math.max(Number((this.db.prepare('SELECT MAX(id) AS n FROM findings').get() as { n: number | null }).n ?? 0), this.kvGet('lastFinding', 0)) + 1;
    this.kvSet('lastFinding', id);
    return Number(this.db.prepare(
      'INSERT INTO findings(id, ts, author, kind, title, status, proof, evidence, request_ids, lead_id) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
    ).run(id, Date.now(), f.author, f.kind, f.title, f.status, f.proof, JSON.stringify(f.evidence), JSON.stringify(f.requestIds), f.leadId ?? null).lastInsertRowid);
  }
  private findingRow = (r: any): Finding => ({
    id: r.id, ts: r.ts, author: r.author, kind: r.kind, title: r.title, status: r.status, proof: r.proof,
    evidence: JSON.parse(r.evidence), requestIds: JSON.parse(r.request_ids), agentOpinion: r.agent_opinion, leadId: r.lead_id ?? null,
  });
  listFindings(): Finding[] {
    return (this.db.prepare('SELECT * FROM findings ORDER BY id DESC').all() as any[]).map(this.findingRow);
  }
  getFinding(id: number): Finding | null {
    const r = this.db.prepare('SELECT * FROM findings WHERE id = ?').get(id);
    return r ? this.findingRow(r) : null;
  }
  addCallback(c: { token: string; note: string; author: string; leadId: number | null; serve?: string | null; contentType?: string | null }) {
    this.db.prepare('INSERT INTO callbacks(token, ts, note, author, lead_id, serve, content_type) VALUES(?, ?, ?, ?, ?, ?, ?)').run(c.token, Date.now(), c.note, c.author, c.leadId, c.serve ?? null, c.contentType ?? null);
  }
  getCallback(token: string): { token: string; ts: number; note: string; author: string; serve: string | null; contentType: string | null } | null {
    return (this.db.prepare('SELECT token, ts, note, author, serve, content_type AS contentType FROM callbacks WHERE token = ?').get(token) as any) ?? null;
  }
  removeCallback(token: string) {
    this.db.prepare('DELETE FROM callback_hits WHERE token = ?').run(token);
    this.db.prepare('DELETE FROM callbacks WHERE token = ?').run(token);
  }
  /** Recorded requests that carried a callback address, oldest first. */
  requestsCarrying(token: string): number[] {
    return (this.db.prepare(`SELECT rowid FROM requests_fts WHERE requests_fts MATCH ? ORDER BY rowid LIMIT 8`).all(`{url req} : "${token}"`) as { rowid: number }[]).map((r) => r.rowid);
  }
  listCallbacks(): { token: string; ts: number; note: string; author: string; hits: number; serve: string | null }[] {
    return this.db.prepare('SELECT c.token, c.ts, c.note, c.author, c.serve, (SELECT count(*) FROM callback_hits h WHERE h.token = c.token) AS hits FROM callbacks c ORDER BY c.ts DESC LIMIT 200').all() as any;
  }
  addCallbackHit(h: { token: string; method: string; path: string; remote: string; headers: [string, string][]; body: string }) {
    this.db.prepare('INSERT INTO callback_hits(ts, token, method, path, remote, headers, body) VALUES(?, ?, ?, ?, ?, ?, ?)').run(Date.now(), h.token, h.method, h.path, h.remote, JSON.stringify(h.headers), h.body);
  }
  /** Newest first. */
  listCallbackHits(token?: string, limit = 100): { id: number; ts: number; token: string; method: string; path: string; remote: string; headers: [string, string][]; body: string }[] {
    const rows = token
      ? this.db.prepare('SELECT * FROM callback_hits WHERE token = ? ORDER BY id DESC LIMIT ?').all(token, limit)
      : this.db.prepare('SELECT * FROM callback_hits ORDER BY id DESC LIMIT ?').all(limit);
    return (rows as any[]).map((r) => ({ ...r, headers: JSON.parse(r.headers) }));
  }
  /**
   * Endpoints that look like an AI feature. A POST counts when its path is named like one, when it sends a chat-shaped body
   * (messages with roles, or a prompt), or when the reply comes in pieces. A GET counts only when its path is named like one and the reply is a stream:
   * a plain event stream is more often notifications.
   */
  aiPaths(): { host: string; port: number; path: string }[] {
    const named = "(path LIKE '%chat%' OR path LIKE '%completion%' OR path LIKE '%assistant%' OR path LIKE '%copilot%' OR path LIKE '%/ask%' OR path LIKE '%llm%' OR path LIKE '%/ai/%' OR path LIKE '%/ai' OR path LIKE '%prompt%' OR path LIKE '%generate%' OR path LIKE '%/agent%' OR path LIKE '%/v1/messages%' OR path LIKE '%/v1/responses%')";
    const stream = "(mime LIKE '%event-stream%' OR mime LIKE '%ndjson%' OR mime LIKE '%jsonl%')";
    const rows = this.db.prepare(`SELECT DISTINCT host, port, path FROM requests WHERE (method = 'POST' AND (${named} OR ${stream}
      OR id IN (SELECT rowid FROM requests_fts WHERE requests_fts MATCH 'req : ("messages" AND "role" AND "content") OR req : "prompt"')))
      OR (method = 'GET' AND ${named} AND ${stream}) LIMIT 500`).all() as { host: string; port: number; path: string }[];
    return rows.map((r) => ({ ...r, path: r.path.split('?')[0] }));
  }
  /** Labels requests as sent by a test user. A request that already has a user keeps it. */
  tagIdentity(ids: number[], name: string) {
    const q = this.db.prepare('UPDATE requests SET identity = ? WHERE id = ? AND identity IS NULL');
    for (const id of ids) q.run(name, id);
  }
  removeFinding(id: number) { this.db.prepare('DELETE FROM findings WHERE id = ?').run(id); }
  setFindingEvidence(id: number, evidence: unknown) {
    this.db.prepare('UPDATE findings SET evidence = ? WHERE id = ?').run(JSON.stringify(evidence), id);
  }
  /** Counts requests that were sent before the lead existed towards it. A request already counted for another lead stays there. */
  creditRequests(leadId: number, ids: number[], move = false): number {
    let n = 0;
    const q = this.db.prepare(`UPDATE requests SET lead_id = ? WHERE id = ?${move ? '' : ' AND lead_id IS NULL'}`);
    for (const id of ids) n += Number(q.run(leadId, id).changes);
    return n;
  }
  setFindingOpinion(id: number, opinion: string) {
    this.db.prepare('UPDATE findings SET agent_opinion = ? WHERE id = ?').run(opinion, id);
  }

  // --- Request Sender tabs
  private tabRow = (r: any): SenderTab => ({
    id: r.id, title: r.title, group: r.grp, target: JSON.parse(r.target), raw: r.raw, author: r.author,
    pins: JSON.parse(r.pins), changed: JSON.parse(r.changed), lastRequestId: r.last_request_id,
  });
  createTab(t: Omit<SenderTab, 'id' | 'pins' | 'changed' | 'lastRequestId'> & { changed?: string[] }): SenderTab {
    const id = Number(this.db.prepare('INSERT INTO sender_tabs(title, grp, target, raw, author, changed) VALUES(?, ?, ?, ?, ?, ?)')
      .run(t.title, t.group ?? null, JSON.stringify(t.target), t.raw, t.author, JSON.stringify(t.changed ?? [])).lastInsertRowid);
    return this.getTab(id)!;
  }
  getTab(id: number): SenderTab | null {
    const r = this.db.prepare('SELECT * FROM sender_tabs WHERE id = ?').get(id);
    return r ? this.tabRow(r) : null;
  }
  listTabs(): SenderTab[] {
    return (this.db.prepare('SELECT * FROM sender_tabs ORDER BY id').all() as any[]).map(this.tabRow);
  }
  saveTab(t: SenderTab) {
    this.db.prepare('UPDATE sender_tabs SET title = ?, grp = ?, target = ?, raw = ?, author = ?, pins = ?, changed = ?, last_request_id = ? WHERE id = ?')
      .run(t.title, t.group, JSON.stringify(t.target), t.raw, t.author, JSON.stringify(t.pins), JSON.stringify(t.changed), t.lastRequestId, t.id);
  }
  deleteTab(id: number) { this.db.prepare('DELETE FROM sender_tabs WHERE id = ?').run(id); }

  // --- leads (the research graph is drawn from these plus what the log shows actually ran)
  private leadRow = (r: any): Lead => ({
    id: r.id, parentId: r.parent_id, kind: r.kind, title: r.title, note: r.note, author: r.author, stopReason: r.stop_reason,
    placedByTester: !!r.placed_by_tester, pos: r.pos, ts: r.ts, endpoint: r.endpoint ?? null, claim: r.claim ?? null,
  });
  addLead(l: Pick<Lead, 'parentId' | 'kind' | 'title' | 'note' | 'author' | 'placedByTester'> & { endpoint?: string | null }): Lead {
    const pos = ((this.db.prepare('SELECT max(pos) AS m FROM leads').get() as any).m ?? 0) + 1;
    const id = Number(this.db.prepare('INSERT INTO leads(parent_id, kind, title, note, author, placed_by_tester, pos, ts, endpoint) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(l.parentId, l.kind, l.title, l.note, l.author, l.placedByTester ? 1 : 0, pos, Date.now(), l.endpoint ?? null).lastInsertRowid);
    return this.getLead(id)!;
  }
  getLead(id: number): Lead | null {
    const r = this.db.prepare('SELECT * FROM leads WHERE id = ?').get(id);
    return r ? this.leadRow(r) : null;
  }
  listLeads(): Lead[] { return (this.db.prepare('SELECT * FROM leads ORDER BY pos').all() as any[]).map(this.leadRow); }
  saveLead(l: Lead) {
    this.db.prepare('UPDATE leads SET parent_id = ?, kind = ?, title = ?, note = ?, stop_reason = ?, placed_by_tester = ?, pos = ?, endpoint = ?, claim = ? WHERE id = ?')
      .run(l.parentId, l.kind, l.title, l.note, l.stopReason, l.placedByTester ? 1 : 0, l.pos, l.endpoint, l.claim, l.id);
  }
  /** Every recorded path with how often it was requested, split by the lead the request was sent for. */
  pathCounts(): { scheme: string; host: string; port: number; path: string; leadId: number | null; n: number; firstId: number; found: number }[] {
    return this.db.prepare('SELECT scheme, host, port, path, lead_id AS leadId, count(*) AS n, min(id) AS firstId, sum(CASE WHEN status IS NOT NULL AND status NOT IN (404, 405) THEN 1 ELSE 0 END) AS found FROM requests GROUP BY scheme, host, port, path, lead_id').all() as any[];
  }
  /** Pages answered with a plain 200, with a fingerprint of what they held. */
  htmlPages(): { id: number; source: string; host: string; port: number; path: string; body: string }[] {
    return this.db.prepare("SELECT id, source, host, port, path, resp_body AS body FROM requests WHERE status = 200 AND mime LIKE 'text/html%' AND resp_body IS NOT NULL AND method = 'GET'").all() as any[];
  }
  deleteLead(id: number) { for (const [t, c] of [['leads', 'id'], ['code_areas', 'lead_id'], ['research_rounds', 'lead_id']]) this.db.prepare(`DELETE FROM ${t} WHERE ${c} = ?`).run(id); }

  // --- low-level research: areas of the code and the rounds of work on each
  private areaRow = (r: any): CodeArea => ({ leadId: r.lead_id, source: r.source, file: r.file, fn: r.fn, reach: r.reach, priority: r.priority });
  addArea(a: CodeArea) { this.db.prepare('INSERT INTO code_areas(lead_id, source, file, fn, reach, priority) VALUES(?, ?, ?, ?, ?, ?)').run(a.leadId, a.source, a.file, a.fn, a.reach, a.priority); }
  getArea(leadId: number): CodeArea | null { const r = this.db.prepare('SELECT * FROM code_areas WHERE lead_id = ?').get(leadId); return r ? this.areaRow(r) : null; }
  listAreas(): CodeArea[] { return (this.db.prepare('SELECT * FROM code_areas ORDER BY lead_id').all() as any[]).map(this.areaRow); }
  private roundRow = (r: any): Round => ({ id: r.id, leadId: r.lead_id, n: r.n, ts: r.ts, author: r.author, question: r.question, read: JSON.parse(r.read), learned: r.learned, untried: r.untried, ended: r.ended, closed: !!r.closed, replays: r.replays });
  addRound(r: { leadId: number; author: string; question: string }): Round {
    const n = (this.db.prepare('SELECT count(*) AS n FROM research_rounds WHERE lead_id = ?').get(r.leadId) as { n: number }).n + 1;
    this.db.prepare('INSERT INTO research_rounds(lead_id, n, ts, author, question) VALUES(?, ?, ?, ?, ?)').run(r.leadId, n, Date.now(), r.author, r.question);
    return this.openRound(r.leadId)!;
  }
  openRound(leadId: number): Round | null { const r = this.db.prepare('SELECT * FROM research_rounds WHERE lead_id = ? AND ended IS NULL').get(leadId); return r ? this.roundRow(r) : null; }
  listRounds(leadId?: number): Round[] { return (this.db.prepare(`SELECT * FROM research_rounds${leadId ? ' WHERE lead_id = ?' : ''} ORDER BY id`).all(...(leadId ? [leadId] : [])) as any[]).map(this.roundRow); }
  endRound(id: number, r: { read: string[]; learned: string; untried: string; closed: boolean }) {
    this.db.prepare('UPDATE research_rounds SET read = ?, learned = ?, untried = ?, closed = ?, ended = ? WHERE id = ?').run(JSON.stringify(r.read), r.learned, r.untried, r.closed ? 1 : 0, Date.now(), id);
  }
  countReplay(roundId: number) { this.db.prepare('UPDATE research_rounds SET replays = replays + 1 WHERE id = ?').run(roundId); }

  /** What actually ran for each lead: requests sent, the time of the latest one, and findings by status. */
  leadActivity(): Map<number, { requests: number; runs: number; lastTs: number; confirmed: number; byHand: number; needsReview: number; actions: number }> {
    const out = new Map<number, { requests: number; runs: number; lastTs: number; confirmed: number; byHand: number; needsReview: number; actions: number }>();
    const at = (id: number) => { if (!out.has(id)) out.set(id, { requests: 0, runs: 0, lastTs: 0, confirmed: 0, byHand: 0, needsReview: 0, actions: 0 }); return out.get(id)!; };
    for (const r of this.db.prepare('SELECT lead_id AS id, count(*) AS n, max(ts) AS last FROM requests WHERE lead_id IS NOT NULL GROUP BY lead_id').all() as any[]) {
      const a = at(r.id); a.requests = r.n; a.lastTs = r.last;
    }
    for (const r of this.db.prepare("SELECT lead_id AS id, count(*) AS n, max(ts) AS last FROM action_log WHERE lead_id IS NOT NULL AND outcome = 'ok' GROUP BY lead_id").all() as any[]) {
      const a = at(r.id); a.actions = r.n; a.lastTs = Math.max(a.lastTs, r.last);
    }
    // Fuzzing that worked and inputs that were replayed test a lead on code, as requests do on a running target.
    for (const r of this.db.prepare("SELECT lead_id AS id, count(*) AS n FROM native_fuzz WHERE lead_id IS NOT NULL AND status = 'done' GROUP BY lead_id UNION ALL SELECT lead_id, count(*) FROM action_log WHERE lead_id IS NOT NULL AND action = 'native.replay' AND outcome = 'ok' GROUP BY lead_id").all() as any[]) at(r.id).runs += r.n;
    for (const r of this.db.prepare("SELECT lead_id AS id, status, kind = 'by-hand' AS hand, count(*) AS n FROM findings WHERE lead_id IS NOT NULL GROUP BY lead_id, status, 3").all() as any[]) {
      const a = at(r.id);
      if (r.status !== 'confirmed') a.needsReview += r.n;
      else { a.confirmed += r.n; if (r.hand) a.byHand += r.n; }
    }
    return out;
  }
  setFindingLead(id: number, leadId: number | null) { this.db.prepare('UPDATE findings SET lead_id = ? WHERE id = ?').run(leadId, id); }

  // --- Bulk Sender
  private attackRow = (r: any): BulkAttack => ({
    id: r.id, title: r.title, target: JSON.parse(r.target), raw: r.raw, type: r.type, payloadSets: JSON.parse(r.payload_sets), ratePerSec: r.rate,
    match: JSON.parse(r.match), author: r.author, status: r.status, total: r.total,
    done: (this.db.prepare('SELECT count(*) AS n FROM bulk_results WHERE attack_id = ?').get(r.id) as any).n,
  });
  saveAttack(a: Omit<BulkAttack, 'id' | 'done'> & { id?: number }): BulkAttack {
    const args = [a.title, JSON.stringify(a.target), a.raw, a.type, JSON.stringify(a.payloadSets), a.ratePerSec, JSON.stringify(a.match), a.author, a.status, a.total];
    let id = a.id;
    if (id) this.db.prepare('UPDATE bulk_attacks SET title = ?, target = ?, raw = ?, type = ?, payload_sets = ?, rate = ?, match = ?, author = ?, status = ?, total = ? WHERE id = ?').run(...args, id);
    else id = Number(this.db.prepare('INSERT INTO bulk_attacks(title, target, raw, type, payload_sets, rate, match, author, status, total) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').run(...args).lastInsertRowid);
    return this.getAttack(id)!;
  }
  getAttack(id: number): BulkAttack | null {
    const r = this.db.prepare('SELECT * FROM bulk_attacks WHERE id = ?').get(id);
    return r ? this.attackRow(r) : null;
  }
  listAttacks(): BulkAttack[] { return (this.db.prepare('SELECT * FROM bulk_attacks ORDER BY id').all() as any[]).map(this.attackRow); }
  deleteAttack(id: number) {
    this.db.prepare('DELETE FROM bulk_results WHERE attack_id = ?').run(id);
    this.db.prepare('DELETE FROM bulk_attacks WHERE id = ?').run(id);
  }
  clearResults(id: number) { this.db.prepare('DELETE FROM bulk_results WHERE attack_id = ?').run(id); }
  addResult(attackId: number, r: BulkResult) {
    this.db.prepare('INSERT OR REPLACE INTO bulk_results(attack_id, idx, payloads, request_id, status, length, ms, matches, error) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(attackId, r.idx, JSON.stringify(r.payloads), r.requestId, r.status, r.length, r.ms, JSON.stringify(r.matches), r.error);
  }
  listResults(attackId: number): BulkResult[] {
    return (this.db.prepare('SELECT * FROM bulk_results WHERE attack_id = ? ORDER BY idx').all(attackId) as any[]).map((r) => ({
      idx: r.idx, payloads: JSON.parse(r.payloads), requestId: r.request_id, status: r.status, length: r.length, ms: r.ms, matches: JSON.parse(r.matches), error: r.error,
    }));
  }

  // --- secrets vault for placeholders shown to models
  putSecret(placeholder: string, value: string) {
    this.db.prepare('INSERT OR IGNORE INTO secrets(placeholder, value) VALUES(?, ?)').run(placeholder, value);
  }
  allSecrets(): { placeholder: string; value: string }[] {
    return this.db.prepare('SELECT placeholder, value FROM secrets').all() as any;
  }
}
