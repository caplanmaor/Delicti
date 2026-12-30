import { EventEmitter } from 'node:events';
import type { z } from 'zod';
import { Store } from './store.js';
import { Redactor } from './redact.js';
import { inScope, SAFE_METHODS } from './scope.js';
import { parseRequest, urlOf } from './httpText.js';
import { rateLimitWait, sendRaw, type RawResponse } from './rawSender.js';
import { isRegistering, signInOf, signInResult, SignInGuard } from './signInGuard.js';
import { ChangeGuard } from './changeGuard.js';
import { authHeadersOf } from './accessTester.js';
import {
  actorLabel, BlockedError, type ActionResult, type Actor, type Identity, type Scope, type Source, type Target, type TaskState,
} from './types.js';
import { registerActions } from './actions.js';
import { registerMoreActions } from './actions2.js';
import { registerAgentTools } from './actions3.js';
import { registerReportActions } from './report.js';
import { registerAiPack } from './aiPack.js';
import { registerCompare } from './compare.js';
import { registerPromises } from './promises.js';
import { registerSteer } from './steer.js';
import { registerRecon } from './recon.js';
import { registerIdeas } from './ideas.js';
import { exitText, startAgain, telling, tryOf, type AppBox } from './appBox.js';
import { nativeLimitsOf, registerNative } from './native/actions.js';
import type { NativeLimits, Sandbox } from './native/sandbox.js';

export type Effect = 'read' | 'draft' | 'setting' | 'network' | 'compute' | 'control';

export interface RunOutput { result?: unknown; detail?: string; undo?: unknown }
export interface ActionDef<S extends z.ZodType = z.ZodType> {
  name: string;
  /** Which tool tab the action belongs to, for "New" badges and filtering. */
  tool: string;
  description: string;
  schema: S;
  /** read: no change. draft: prepares work. setting: undoable configuration. network: sends to a target. compute: runs code in a container. control: tester-only switches. */
  effect: Effect;
  testerOnly?: boolean;
  /** Parameters in which an agent's {{secret:...}} placeholders stay as they are, because the answer would show the real value in another form. */
  asIs?: string[];
  /** Network actions list every request they will send so scope, limits and approval are checked first. */
  targets?: (e: Engine, params: z.infer<S>, agent?: boolean) => { url: string; method: string; text?: string }[];
  /** Why this needs the tester's approval before an agent may do it, or null. Checked for compute actions. */
  asks?: (e: Engine, params: z.infer<S>) => string | null;
  /** Left out of the tools agents are given while this is true, because it could not be used. */
  hidden?: (e: Engine) => boolean;
  run: (e: Engine, params: z.infer<S>, actor: Actor, reason: string | null, ctx: { leadId: number | null }) => Promise<RunOutput> | RunOutput;
}

export interface SendRequest {
  target: Target; bytes: Buffer; source: Source; reason?: string | null; identity?: string | null; timeoutMs?: number; leadId?: number | null;
  exchange?: () => Promise<RawResponse>;
}

/** `stopped` is there when the tested app fell over on it. */
export interface Sent { id: number; response: RawResponse; stopped?: string }

export interface ProxyControl {
  status(): { running: boolean; port: number | null; caFingerprint: string | null; profilePorts: Record<string, number> };
  start(port?: number): Promise<void>;
  stop(): Promise<void>;
  interceptQueue(): unknown[];
  resolveIntercept(id: string, decision: 'forward' | 'drop', raw?: string): boolean;
  profilePort(profile: string): Promise<number>;
}
export interface BrowserControl {
  open(profile: string, url?: string): Promise<{ profile: string; browser: string; pid: number | undefined }>;
}

/** A new project is agent-first: the agent may send, inside limits, as soon as the tester has put a target in scope. */
export const DEFAULT_LIMITS = { maxRequests: 500, maxRatePerSec: 10, maxSpendUsd: 5 };
export const DEFAULT_TASK: TaskState = { mode: 'auto', limits: DEFAULT_LIMITS, used: { requests: 0, spendUsd: 0 }, takenOver: false, takeoverLogId: null };

/**
 * The action layer. The interface, the built-in agent and outside agents all call `dispatch`,
 * and every safety rule is enforced here, in code, outside any model.
 */
export class Engine extends EventEmitter {
  store: Store;
  redactor: Redactor;
  readonly actions = new Map<string, ActionDef>();
  services: { proxy?: ProxyControl; browser?: BrowserControl; sandbox?: Sandbox } = {};
  /** Ports on this computer that belong to Delicti itself. Agents may not send there, whatever the scope says. */
  readonly ownPorts = new Set<number>();
  private nextSendAt = 0;
  /** When each rate-limiting host may be sent agent requests again. */
  private restUntil = new Map<string, number>();
  private signIns = new SignInGuard(() => this.store);
  private changes = new ChangeGuard(() => this.store, () => this.identities, (s) => this.redactor.redactText(s));
  /** Sign-ins to one account go out one at a time, so the guard sees each answer before the next is sent. */
  private signInQueue = new Map<string, Promise<unknown>>();
  /** The tested app is being started again. Agent requests wait for it, and every request that got no answer shares what it found. */
  private waking: Promise<string | null> | null = null;
  /** Bulk attacks in flight, so they can be stopped. */
  readonly running = new Map<number, { cancelled: boolean }>();
  /** The container work in flight. One at a time: each may use all the memory and processors it is allowed. */
  private jobs = new Set<{ what: string; stop: AbortController; /** Asks work that can to finish early and hand over what it has. */ end: AbortController; canEnd: boolean; atMost: number; go: (() => void) | null }>();

  constructor(dbPath: string) {
    super();
    this.store = new Store(dbPath);
    this.redactor = new Redactor(this.store);
    registerActions(this);
    registerMoreActions(this);
    registerAgentTools(this);
    registerReportActions(this);
    registerAiPack(this);
    registerNative(this);
    registerRecon(this);
    registerSteer(this);
    registerCompare(this);
    registerPromises(this);
    registerIdeas(this);
  }

  /** Closes the open project and opens another. Work in flight is stopped first; nothing carries over. */
  open(dbPath: string) {
    for (const r of this.running.values()) r.cancelled = true;
    this.running.clear();
    this.stopJobs();
    this.store.close();
    this.store = new Store(dbPath);
    this.redactor = new Redactor(this.store);
    this.nextSendAt = 0;
    this.restUntil.clear();
    this.emit('event', { type: 'project' });
  }

  define<S extends z.ZodType>(def: ActionDef<S>) { this.actions.set(def.name, def as unknown as ActionDef); }

  get task(): TaskState { return this.store.kvGet('task', DEFAULT_TASK); }
  set task(t: TaskState) { if (t.takenOver) this.stopJobs(); this.store.kvSet('task', t); this.changed('task'); }
  private stopJobs() { void this.services?.sandbox?.closeShells?.().catch(() => {}); for (const j of this.jobs) { j.stop.abort(); j.go?.(); } }
  /** Ends one job by its name. False when there is none by that name. */
  stopJob(what: string): boolean { const j = [...this.jobs].find((x) => x.what === what); if (j?.canEnd && !j.go) j.end.abort(); else j?.stop.abort(); j?.go?.(); return !!j; }
  /** Ends all container work and waits until the containers are gone. Without the wait, they go on running after Delicti has closed. */
  async endJobs(atMostMs = 20_000): Promise<void> {
    this.stopJobs();
    for (const until = Date.now() + atMostMs; this.jobs.size && Date.now() < until;) await new Promise((r) => setTimeout(r, 50));
    await this.services.sandbox?.closeShells?.().catch(() => {});
  }
  /** Jobs that wait for a free place. */
  get queued(): number { return [...this.jobs].filter((j) => j.go).length; }
  /** What runs in containers now, and what waits for a place. */
  get jobList(): { running: string[]; waiting: string[] } { const all = [...this.jobs]; return { running: all.filter((j) => !j.go).map((j) => j.what), waiting: all.filter((j) => j.go).map((j) => j.what) }; }
  /** What a job printed so far, for whoever waits for it. `at` counts from its first character, `text` is what is still kept. */
  private printed = new Map<string, { at: number; text: string }>();
  hears(what: string, text: string) { const p = this.printed.get(what) ?? { at: 0, text: '' }; p.text += text; if (p.text.length > 400_000) { const cut = p.text.length - 300_000; p.at += cut; p.text = p.text.slice(cut); } this.printed.set(what, p); }
  outputOf(what: string, from = 0): { at: number; text: string; state: 'waiting' | 'running' | 'none' } {
    const p = this.printed.get(what) ?? { at: 0, text: '' }, j = [...this.jobs].find((x) => x.what === what), at = Math.max(p.at, from);
    return { at: at + Math.max(0, p.text.length - (at - p.at)), text: p.text.slice(at - p.at), state: !j ? 'none' : j.go ? 'waiting' : 'running' };
  }
  /** Fuzzing goes on for long, so it leaves one place free. What takes a few minutes at most has a place of its own, so that it never waits behind a build. */
  private hasPlace(job: { what: string; atMost: number }): boolean {
    const most = this.nativeLimitsNow(), now = [...this.jobs].filter((j) => !j.go && j !== job), long = (w: string) => w.startsWith('fuzzing '), short = (j: { what: string; atMost: number }) => !long(j.what) && !j.what.startsWith('build ') && j.atMost <= 6;
    if (short(job) && !now.some(short)) return true;
    return now.length < most && (!long(job.what) || most === 1 || now.filter((j) => long(j.what)).length < most - 1);
  }
  get nativeLimits(): NativeLimits { return nativeLimitsOf(this.store.kvGet<Partial<NativeLimits>>('native.limits', {})); }
  /**
   * The only path from an action to a container. Enforces how many run at once, in order of arrival, and the total time for this project, counts what was used,
   * and hands over the limits each container gets. The work returns a function that writes its result, which is called only
   * if the same project is still open.
   */
  async compute<T>(what: string, atMostMinutes: number, work: (signal: AbortSignal, limits: NativeLimits, end: AbortSignal) => Promise<() => T>, canEnd = false): Promise<() => T> {
    const limits = this.nativeLimits, store = this.store, used = store.kvGet('native.usedMinutes', 0) + [...this.jobs].reduce((s, j) => s + j.atMost, 0);
    if (used + atMostMinutes > limits.totalMinutes) throw new BlockedError(`This could take ${Math.ceil(atMostMinutes)} minutes, and ${Math.max(0, Math.floor(limits.totalMinutes - used))} of the ${limits.totalMinutes} allowed for this project are left. Only the tester can raise that.`);
    if (this.queued >= 20) throw new BlockedError('20 builds and runs are waiting already. Wait for some to end.');
    const job = { what, stop: new AbortController(), end: new AbortController(), canEnd, atMost: atMostMinutes, go: null as (() => void) | null };
    let t0 = Date.now();
    const wait = !this.hasPlace(job);
    this.jobs.add(job);
    try {
      if (wait) await new Promise<void>((r) => { job.go = r; });
      job.go = null; t0 = Date.now();
      if (job.stop.signal.aborted) throw new BlockedError('It was stopped.');
      const done = await work(job.stop.signal, limits, job.end.signal);
      if (store !== this.store) throw new BlockedError('Another project was opened, so the result was dropped.');
      return done;
    } finally {
      this.jobs.delete(job);
      // Kept a moment longer, so that somebody who follows it gets the end.
      setTimeout(() => { if (![...this.jobs].some((j) => j.what === what)) this.printed.delete(what); }, 60_000).unref();
      if (store === this.store) try { store.kvSet('native.usedMinutes', store.kvGet('native.usedMinutes', 0) + (Date.now() - t0) / 60_000); } catch { /* closed */ }
      for (const next of [...this.jobs]) if (next.go && this.hasPlace(next)) { const go = next.go; next.go = null; go(); }
    }
  }
  /** How many may run at once, also while the project is being closed. */
  private nativeLimitsNow(): number { try { return this.nativeLimits.parallel; } catch { return 1; } }
  get scope(): Scope { return this.store.kvGet<Scope>('scope', { include: [], exclude: [] }); }
  get sensitive(): string[] { return this.store.kvGet<string[]>('sensitive', []); }
  get identities(): Record<string, Identity> { return this.store.kvGet('identities', {}); }

/**
   * A finding made by a proof rule always sits on the map: on the lead it was proved for, else on the lead its request was sent for,
   * else on a new lead of its own. An agent that proves something without first adding a lead does not leave it off the map.
   */
  placeFinding(findingId: number, requestIds: number[], leadId: number | null | undefined, actor: Actor) {
    let id = leadId ?? requestIds.map((r) => (this.store.getRequest(r) as { leadId?: number | null } | null)?.leadId).find((l): l is number => !!l) ?? null;
    const given = !!leadId;
    if (!id) {
      const f = this.store.getFinding(findingId);
      if (!f) return;
      id = this.store.addLead({ parentId: null, kind: 'lead', title: f.title.split(': ')[0].slice(0, 120), note: '', author: actorLabel(actor), placedByTester: false }).id;
    }
    if (!given) this.store.setFindingLead(findingId, id);
    this.store.creditRequests(id, requestIds, true);
  }

    changed(...topics: string[]) { this.emit('event', { type: 'changed', topics }); }

  isSensitive(url: string): boolean {
    return this.sensitive.some((p) => {
      try { return new RegExp(p, 'i').test(url); } catch { return url.includes(p); }
    });
  }

  /** Why a request needs the tester's approval before an agent may send it, or null. */
  get confirmChanges(): boolean { return this.store.kvGet('confirmChanges', false); }
  /** Whether agents may change and delete records they did not create. */
  get changeOthers(): boolean { return this.store.kvGet('changeOthers', false); }
  /** How far the agent goes on its own: every endpoint and parameter, or the main flows only. */
  get depth(): 'quick' | 'thorough' { return this.store.kvGet<'quick' | 'thorough'>('depth', 'thorough'); }

  /** Hosts outside scope that a request's path, query or body names as a URL: places the target might be made to contact. */
  foreignHosts(text: string): string[] {
    const scope = this.scope;
    let decoded = text;
    try { decoded = decodeURIComponent(text); } catch { /* keep as written */ }
    const out = new Set<string>();
    for (const m of `${text}\n${decoded}`.matchAll(/\bhttps?:\/\/(?:[^\s\/@"'<>]*@)?(\[[0-9a-f:]+\]|[a-z0-9.-]+)(?::(\d+))?/gi)) {
      const url = m[0].replace(/^(https?:\/\/)[^\/]*@/i, '$1');
      // Names reserved for examples and tests lead nowhere real, so they are free to use as a stand-in for "another site".
      if (/(^|\.)(example\.(com|org|net)|example|test|invalid)$/i.test(m[1])) continue;
      const own = [this.callbackBase, this.store.kvGet<string>('callbacks.public', '')].filter(Boolean).some((b) => url.toLowerCase().startsWith(b!.toLowerCase()));
      if (own) continue;
      if (!inScope(scope, url)) out.add(`${m[1]}${m[2] ? `:${m[2]}` : ''}`);
    }
    return [...out];
  }

  approvalReason(t: { url: string; method: string; text?: string }): string | null {
    // The scope covers where requests go. This covers where a request sends the target.
    const foreign = this.foreignHosts(`${t.url.replace(/^https?:\/\/[^\/]+/i, '')}\n${t.text ?? ''}`);
    if (foreign.length) return `this asks the target to contact ${foreign.slice(0, 3).join(', ')}, which ${foreign.length === 1 ? 'is' : 'are'} out of scope`;
    // Off by default so the agent can work end to end; the tester can turn it on. Sensitive endpoints always ask.
    if (this.confirmChanges && !SAFE_METHODS.has(t.method.toUpperCase())) return `${t.method} ${t.url} may change data`;
    if (this.isSensitive(t.url)) return `${t.url} is marked sensitive`;
    return null;
  }

  async dispatch(actor: Actor, name: string, rawParams: unknown = {}, opts: { reason?: string; approvalId?: number; leadId?: number } = {}): Promise<ActionResult> {
    const out = await this.perform(actor, name, rawParams, opts);
    // A refusal or an error can quote the request, with its real secrets already put back.
    return actor.kind === 'agent' && 'message' in out && out.message ? { ...out, message: this.redactor.redactText(out.message) } : out;
  }

  private async perform(actor: Actor, name: string, rawParams: unknown, opts: { reason?: string; approvalId?: number; leadId?: number }): Promise<ActionResult> {
    const def = this.actions.get(name);
    if (!def) return { status: 'error', message: `Unknown action: ${name}` };
    const agent = actor.kind === 'agent';
    const author = actorLabel(actor);
    const reason = opts.reason?.trim() || null;

    const given = (rawParams ?? {}) as Record<string, unknown>;
    const parsed = def.schema.safeParse(agent ? { ...this.redactor.restoreDeep(given), ...Object.fromEntries((def.asIs ?? []).filter((k) => k in given).map((k) => [k, given[k]])) } : given);
    if (!parsed.success) return { status: 'error', message: parsed.error.issues.map((i) => i.path.length && /received undefined/.test(i.message) ? `"${i.path.join('.')}" is missing` : `${i.path.join('.') || 'params'}: ${i.message}`).join('; ') };
    const params: any = parsed.data;

    const leadId = opts.leadId && this.store.getLead(opts.leadId) ? opts.leadId : null;
    const logBase = { author, action: name, tool: def.tool, params, reason, leadId };
    const block = (message: string): ActionResult => {
      const logId = this.store.log({ ...logBase, outcome: 'blocked', detail: message });
      this.changed('log');
      return { status: 'blocked', message, logId };
    };

    let approvalId: number | null = null;
    try {
      if (agent) {
        if (def.testerOnly || def.effect === 'control') return block(`${name} can only be used by the tester.`);
        if (def.effect !== 'read') {
          if (!reason) return { status: 'error', message: 'Give a one-line reason for this action.' };
          const task = this.task;
          if (task.mode === 'manual') return block('Manual mode: the agent may read but not act. The tester can switch to Assist or Auto.');
          let why: string[] = [];
          if (def.effect === 'compute') {
            if (task.takenOver) return block('The tester has taken over. Nothing new runs until they hand back.');
            if (task.mode !== 'auto') return block('Assist mode: the agent may not build or run code.');
            const ask = def.asks?.(this, params);
            if (ask) why = [ask];
          }
          if (def.effect === 'network') {
            if (task.takenOver) return block('The tester has taken over. No new agent requests until they hand back.');
            if (task.mode !== 'auto') return block('Assist mode: prepare the request and wait for the tester to send it.');
            if (!task.limits) return block('Auto needs a request limit.');
            const targets = def.targets?.(this, params, true) ?? [];
            const scope = this.scope;
            const out = targets.find((t) => !inScope(scope, t.url));
            if (out) return block(scope.include.length ? `Out of scope: ${out.url}` : `Out of scope: ${out.url}. Nothing is in scope yet. Only the tester can add a target: ask them which one they are allowed to test.`);
            if (task.used.requests + targets.length > task.limits.maxRequests) {
              return block(`Request limit reached: ${task.used.requests} of ${task.limits.maxRequests} used, this action needs ${targets.length}.`);
            }
            why = [...new Set(targets.map((t) => this.approvalReason(t)).filter((x): x is string => !!x))];
          }
          if (why.length) {
            const key = JSON.stringify(params);
            const given = opts.approvalId ? this.store.getApproval(opts.approvalId) : null;
            const mine = given && given.action === name && given.author === author && JSON.stringify(given.params) === key;
            if (mine && given.status === 'approved') {
              this.store.setApprovalStatus(given.id, 'used');
              approvalId = given.id;
            } else if (mine && given.status === 'denied') {
              return block('The tester denied this request.');
            } else if (mine && given.status === 'pending') {
              return { status: 'needs_approval', approvalId: given.id, message: 'Still waiting for the tester.' };
            } else {
              const summary = why.slice(0, 5).join('; ');
              const id = this.store.createApproval({ author, action: name, params, reason, why: summary });
              const logId = this.store.log({ ...logBase, outcome: 'needs_approval', detail: summary, approvalId: id });
              this.changed('approvals', 'log');
              return { status: 'needs_approval', approvalId: id, logId, message: `Waiting for the tester's approval: ${summary}. Call again with this approvalId once approved.` };
            }
          }
        }
      }

      const out = await def.run(this, params, actor, reason, { leadId });
      let logId: number | undefined;
      if (def.effect !== 'read') {
        logId = this.store.log({ ...logBase, outcome: 'ok', detail: out.detail, undo: out.undo, approvalId });
        this.changed('log', def.tool, ...(leadId ? ['leads'] : []));
        if (agent) this.emit('event', { type: 'badge', tool: def.tool, text: reason ?? name, author });
      }
      return { status: 'ok', result: agent ? this.redactor.redactDeep(out.result) : out.result, logId };
    } catch (err) {
      if (err instanceof BlockedError) return block(err.message);
      const message = err instanceof Error ? err.message : String(err);
      const logId = this.store.log({ ...logBase, outcome: 'error', detail: message, approvalId });
      this.changed('log');
      return { status: 'error', message, logId };
    }
  }

  /** The lead a draft was prepared for. Whoever presses send, the requests count for that lead. */
  draftLead(kind: 'tab' | 'attack', id: number): number | null {
    const made = this.store.listLog({ limit: 2000 }).find((l) => l.leadId !== null && l.outcome === 'ok' && l.detail === `${kind} ${id}`);
    return made?.leadId && this.store.getLead(made.leadId) ? made.leadId : null;
  }

  /**
   * The only path from an action to a target. Agent sends are re-checked here for mode, take over, scope,
   * request count, rate, repeated failed sign-ins and changes to records that are not theirs, whatever the calling action already verified.
   */
  async send(actor: Actor, req: SendRequest): Promise<Sent> {
    const parsed = parseRequest(req.bytes);
    const attempt = signInOf(parsed);
    const agent = actor.kind === 'agent';
    const theirs = agent && !attempt ? this.changeHeld(req.target, req.bytes, req.identity) : null;
    if (theirs) throw new BlockedError(theirs);
    if (!attempt) {
      const store = this.store;
      const out = await this.deliver(actor, req, parsed);
      if (agent && store === this.store) this.changes.note(req.target, parsed, out.response);
      return out;
    }
    const host = `${req.target.host}:${req.target.port}`;
    const go = async () => {
      const held = actor.kind === 'agent' ? this.signIns.held(host, attempt) : null;
      if (held) throw new BlockedError(held);
      const store = this.store;
      const out = await this.deliver(actor, req, parsed);
      if (store === this.store) {
        this.signIns.note(host, attempt, signInResult(parsed, attempt, out.response), Date.now(), isRegistering(parsed));
        if (agent) this.signIns.noteMade(host, parsed, attempt, out.response.status);
      }
      return out;
    };
    if (actor.kind !== 'agent') return go();
    const key = `${host} ${attempt.account}`;
    const turn = (this.signInQueue.get(key) ?? Promise.resolve()).then(go, go);
    this.signInQueue.set(key, turn);
    try { return await turn; } finally { if (this.signInQueue.get(key) === turn) this.signInQueue.delete(key); }
  }

  /** Why an agent may not send this change, or null: it acts on a record that is neither created in this work nor the user's own. */
  changeHeld(target: Target, bytes: Buffer, identity?: string | null): string | null {
    if (this.changeOthers) return null;
    const parsed = parseRequest(bytes);
    return this.changes.held(target, parsed, identity ?? this.identityOf(target, parsed.headers));
  }

  /**
   * Sends a request whose answer decides something. A rate-limited answer says nothing about access, so it waits
   * as long as the target asks and sends again, twice at most. Every send counts toward the limit.
   */
  async sendPatiently(actor: Actor, req: SendRequest): Promise<Sent> {
    for (let tries = 0; ; tries++) {
      const store = this.store;
      const out = await this.send(actor, req);
      const wait = rateLimitWait(out.response);
      if (wait === null || tries >= 2) return out;
      await new Promise((r) => setTimeout(r, wait * 1000));
      if (store !== this.store) throw new BlockedError('Another project was opened, so this was not sent again.');
    }
  }

  /** Why an agent may not send this right now. Checked before a request waits its turn and again after. */
  private checkAgentMaySend(url: string): TaskState {
    const task = this.task;
    if (task.takenOver) throw new BlockedError('The tester has taken over. No new agent requests until they hand back.');
    if (task.mode !== 'auto' || !task.limits) throw new BlockedError('Agent requests need Auto mode with limits.');
    if (!inScope(this.scope, url)) throw new BlockedError(`Out of scope: ${url}`);
    const u = new URL(url);
    if (this.ownPorts.has(Number(u.port)) && /^(localhost|127\.|\[)/.test(u.hostname)) throw new BlockedError('That is Delicti\'s own port, not the target.');
    if (task.used.requests >= task.limits.maxRequests) throw new BlockedError(`Request limit reached (${task.limits.maxRequests}).`);
    return task;
  }

  private async deliver(actor: Actor, req: SendRequest, parsed: ReturnType<typeof parseRequest>): Promise<Sent> {
    const url = urlOf(req.target, parsed.target);
    const host = `${req.target.host}:${req.target.port}`;
    if (actor.kind === 'agent') {
      const store = this.store;
      if (this.waking) await this.waking;
      const { limits } = this.checkAgentMaySend(url);
      for (let rest; (rest = (this.restUntil.get(host) ?? 0) - Date.now()) > 0;) await new Promise((r) => setTimeout(r, rest));
      await this.pace(limits!.maxRatePerSec);
      if (store !== this.store) throw new BlockedError('Another project was opened, so this was not sent.');
      const fresh = this.checkAgentMaySend(url);
      this.store.kvSet('task', { ...fresh, used: { ...fresh.used, requests: fresh.used.requests + 1 } });
    }
    const since = Date.now();
    const id = this.store.insertRequest({
      source: req.source, author: actorLabel(actor), reason: req.reason, identity: req.identity ?? this.identityOf(req.target, parsed.headers), leadId: req.leadId, method: parsed.method || '?', target: req.target,
      path: parsed.target, reqHeaders: parsed.headers, reqBody: parsed.body, rawRequest: req.bytes,
    });
    const response = req.exchange ? await req.exchange() : await sendRaw(req.target, req.bytes, { timeoutMs: req.timeoutMs });
    const rest = rateLimitWait(response);
    if (rest !== null) this.restUntil.set(host, Date.now() + rest * 1000);
    if (response.tlsError) this.noteCertificate(`${req.target.host}:${req.target.port}`, response.tlsError);
    this.store.setResponse(id, { status: response.status, respHeaders: response.headers, respBody: response.body, durationMs: response.durationMs, error: response.error });
    this.changed('traffic', 'task');
    const stopped = response.status === null && !req.exchange ? await this.lookIfStopped(actor, req.target, id, since) : null;
    return { id, response, ...(stopped ? { stopped } : {}) };
  }

  /** The container the tested app runs in, when the start command named it. */
  get appBox(): AppBox | null { return this.store.kvGet<AppBox | null>('appBox', null); }

  /** After a request without an answer: did the app fall over? Then it is started again, and what happened is kept as a finding for the tester. */
  private lookIfStopped(actor: Actor, target: { host: string; port: number }, id: number, since: number): Promise<string | null> {
    const box = this.appBox, store = this.store;
    if (!box || target.port !== box.port || !/^(localhost|127\.)/.test(target.host)) return Promise.resolve(null);
    this.waking ??= (async () => {
      const s = await startAgain(box, since).catch(() => null);
      if (!s || store !== this.store) return null;
      // Everything that was under way when it fell over. One of them did it.
      const silent = store.listRequests({ limit: 60 }).filter((r) => r.status === null && r.id >= id - 50 && r.ts >= since - 60_000 && !store.listFindings().some((f) => f.kind === 'stopped' && [...f.requestIds, ...((f.evidence as { again?: number[] }).again ?? [])].includes(r.id)));
      const cut = silent.length ? silent.map((r) => r.id).sort((a, b) => a - b).slice(0, 20) : [id], first = store.getRequest(cut[0])!;
      // A request that was answered before is seldom what did it. More likely an earlier one left work behind, such as an upload.
      const recent = store.listRequests({ limit: 400 }), asked = tryOf(first.method, first.path);
      const innocent = cut.every((n) => { const r = recent.find((x) => x.id === n); return !!r && ['GET', 'HEAD'].includes(r.method) && recent.some((x) => x.id < n && x.status !== null && tryOf(x.method, x.path) === tryOf(r.method, r.path)); });
      const left = innocent ? recent.filter((r) => r.status !== null && r.id < cut[0] && r.ts > since - 60_000 && !['GET', 'HEAD', 'OPTIONS'].includes(r.method)).sort((a, b) => b.id - a.id)[0] : undefined;
      const how = s.hung ? 'it ran on, but answered nothing any more' : exitText(s.exitCode);
      const ids = left ? [left.id, ...cut] : cut, about = left ? `soon after ${tryOf(left.method, left.path)}` : cut.length === 1 ? asked : '';
      const key = about && s.hung ? `hangs ${about}` : about;
      const lines = telling(s.log), after = s.back ? 'It was started again and answers.' : 'It was started again and does not answer: what it stored may stop it at every start, which is worse than one stop.';
      const old = key ? store.listFindings().find((f) => f.kind === 'stopped' && (f.evidence as { key?: string }).key === key) : undefined;
      if (old) {
        const x = old.evidence as { times?: number; again?: number[] };
        store.setFindingEvidence(old.id, { ...x, times: (x.times ?? 1) + 1, again: [...(x.again ?? []), ...ids].slice(-200) });
        this.changed('findings');
        return `The app stopped again (${how}), as in finding ${old.id}: ${(x.times ?? 1) + 1} times now. ${after}`;
      }
      const findingId = store.addFinding({
        author: actorLabel(actor), kind: 'stopped', status: 'needs_review', leadId: null, requestIds: ids,
        title: `The app ${s.hung ? 'hangs' : 'stops'}: ${about || `one of ${ids.length} requests sent together`}`.slice(0, 200),
        proof: `${s.hung ? 'The app went on running but answered nothing any more, not even a plain request sent twice,' : `The app's container ended with ${exitText(s.exitCode)}`} while ${cut.length === 1 ? `request ${cut[0]} was` : `requests ${cut.join(', ')} were`} waiting for an answer. ${left ? `That request was answered before, so request ${left.id}, the last change before it, is the likelier cause. ` : ''}${after}`,
        evidence: { key, exitCode: s.exitCode, log: lines.join('\n'), back: s.back },
      });
      this.placeFinding(findingId, ids, null, actor);
      this.changed('findings');
      return `The app stopped (${how}). ${after} Kept as finding ${findingId}, which needs review. ${left ? `Request ${left.id} (${left.method} ${left.path.slice(0, 80)}) came just before and is the likelier cause: send it alone, wait, and see. ` : ids.length > 1 ? `Requests ${ids.join(', ')} were under way: send them one at a time to see which did it. ` : 'Send it once more to see whether it does so every time. '}Its log ended with:\n${lines.slice(-6).map((l) => `  ${l.slice(0, 200)}`).join('\n')}`;
    })().finally(() => { this.waking = null; });
    return this.waking;
  }

  /** The test user whose saved session a request carries, if any. */
  identityOf(target: { host: string; port: number }, headers: [string, string][]): string | null {
    const auth = JSON.stringify(authHeadersOf(headers));
    if (auth === '{}') return null;
    const key = `${target.host}:${target.port}`;
    for (const [name, id] of Object.entries(this.identities)) if (JSON.stringify(id.auth[key] ?? null) === auth) return name;
    return null;
  }
  /** Where the callback listener answers on this computer, when it is running. */
  callbackBase: string | null = null;
  /** The open project, as the tester named it. Set by the app; an outside agent reads it to know where it is working. */
  project: { id: string; name: string } | null = null;

  /** Hosts whose certificate is not trusted (self-signed, expired, wrong name). Worth knowing, and worth reporting. */
  get certificates(): Record<string, string> { return this.store.kvGet<Record<string, string>>('certificates', {}); }
  private noteCertificate(host: string, why: string) {
    const all = this.certificates;
    if (all[host] === why) return;
    this.store.kvSet('certificates', { ...all, [host]: why });
    this.changed('traffic');
  }

  private async pace(maxPerSec: number) {
    const gap = 1000 / Math.max(maxPerSec, 0.1);
    const at = Math.max(Date.now(), this.nextSendAt);
    this.nextSendAt = at + gap;
    if (at > Date.now()) await new Promise((r) => setTimeout(r, at - Date.now()));
  }

  /** Called by the proxy for every recorded request, to keep each profile's latest sign-in per host and port, so two local targets never share a session. */
  observeAuth(profile: string, host: string, auth: Record<string, string>) {
    if (!Object.keys(auth).length) return;
    const ids = this.identities;
    const id = ids[profile] ?? { markers: [], auth: {} };
    const prev = JSON.stringify(id.auth[host] ?? {});
    id.auth[host] = { ...(id.auth[host] ?? {}), ...auth };
    if (JSON.stringify(id.auth[host]) === prev) return;
    id.at = { ...(id.at ?? {}), [host]: Date.now() };
    ids[profile] = id;
    this.store.kvSet('identities', ids);
    this.changed('access');
  }

  close() { this.stopJobs(); this.store.close(); }
}
