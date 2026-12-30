import { feed } from '../core/steer.js';
import fs from 'node:fs';
import path from 'node:path';
import { Callbacks } from '../core/aiPack.js';
import { Engine } from '../core/engine.js';
import { looksText } from '../core/httpText.js';
import { takeLock } from '../core/lock.js';
import { McpServer, TokenStore } from '../core/mcp.js';
import { DockerSandbox } from '../core/native/sandbox.js';
import { boxAt } from '../core/appBox.js';
import { ScriptDoor } from '../core/scriptDoor.js';
import { Projects } from '../core/projects.js';
import { sourceName } from '../core/source.js';
import { TESTER, type ScopeRule } from '../core/types.js';
import { Approvals, parseTarget } from './targets.js';

export const CLIENT = 'cli';
export interface DaemonInfo { pid: number; port: number; token: string; started: number; root: string }
export const infoFile = (dataDir: string) => path.join(dataDir, 'daemon.json');
/** Nobody left a test running on purpose for this long. */
const IDLE_MS = 8 * 3_600_000;
const labelOf = (r: ScopeRule) => `${r.host}:${r.port ?? '*'}`;

/** The background process: holds the open project, the limits and the pace, so that separate commands act as one tester. */
export async function startDaemon(dataDir: string, onStop: () => void, idleMs = IDLE_MS) {
  const release = takeLock(dataDir);
  if (!release) throw new Error(`Delicti is already open on ${dataDir}. Close its window, or run the stop command, and try again.`);
  const projects = new Projects(dataDir);
  const engine = new Engine(projects.pathOf(projects.current.id));
  engine.services.sandbox = new DockerSandbox();
  const callbacks = new Callbacks(engine);
  const tokens = new TokenStore(dataDir);
  const approvals = new Approvals(dataDir);
  /** Set once a start command chose the project. Until then the one that was open last is only loaded, not in use. */
  let active = false, lastUse = Date.now();

  /** A project with source code and nothing to send to is known by its code. */
  const codeOf = (name: string) => `code: ${name}`;
  const targetOf = () => { const r = engine.scope.include, s = engine.store.kvGet<{ name: string }[]>('sources', []); return r.length ? `${labelOf(r[0])}${r.length > 1 ? ` +${r.length - 1}` : ''}` : s.length ? codeOf(s[0].name) : null; };
  const nameProject = () => { const p = projects.current; engine.project = { id: p.id, name: p.name ?? p.target ?? 'New project' }; };
  const tester = async (name: string, params: unknown) => { const r = await engine.dispatch(TESTER, name, params); if (r.status !== 'ok') throw new Error(r.message ?? r.status); return r.result as any; };
  const use = (id: string) => { if (id !== projects.current.id) engine.open(projects.pathOf(projects.open(id).id)); active = true; nameProject(); };
  /** A project is reopened with the permission it has today, not the one it had when it was made. */
  const checkAll = (rules: ScopeRule[]) => { for (const r of rules) approvals.check(parseTarget(`${r.scheme ?? 'https'}://${r.host}${r.port ? `:${r.port}` : ''}`)); };
  const info = () => ({ active, project: engine.project, target: targetOf(), scope: engine.scope.include.map(labelOf), sources: engine.store.kvGet<{ name: string }[]>('sources', []).map((s) => s.name), file: projects.pathOf(projects.current.id), depth: engine.depth, callbacks: callbacks.port, pid: process.pid });

  const ops: Record<string, (p: any) => unknown> = {
    info,
    async open(p: { target?: string; fresh?: boolean; name?: string; source?: string; origin?: string; container?: string; minutes?: number }) {
      const t = p.target ? parseTarget(p.target) : null;
      if (t) approvals.check(t);
      if (p.container && !t?.local) throw new Error('--container goes with an app on this computer, such as: start http://localhost:3000 --container my-app');
      const box = p.container ? await boxAt(p.container, t!.rule.port) : null;
      const mine = active && t && engine.scope.include.some((r) => labelOf(r) === t.label);
      if (active && t && !mine) throw new Error(`Already testing ${targetOf()}. To test ${t.url} as well, use: scope add ${t.url}. To test it on its own, run stop first.`);
      if (active && p.fresh) throw new Error('A test is open. Run stop first, then start --new.');
      const code = !t && p.source ? codeOf(sourceName(p.source)) : null;
      if (!mine && !(active && !t)) {
        const known = p.fresh ? undefined : t ? projects.list().find((x) => x.target === t.label || x.target?.startsWith(`${t.label} +`)) : projects.list().find((x) => (code ? x.target === code : x.target));
        if (!t && !known && !code) throw new Error('Nothing to continue. Say what to test, such as: start http://localhost:3000');
        if (known) {
          const was = projects.current.id;
          use(known.id);
          try { checkAll(engine.scope.include); } catch (err) { active = false; if (was !== known.id) engine.open(projects.pathOf(projects.open(was).id)); throw err; }
        } else {
          const blank = !engine.scope.include.length && !projects.current.target;
          use(blank ? projects.current.id : projects.create().id);
          if (t) await tester('scope.set', { include: [t.rule], exclude: [] });
          // An app on this computer has nobody else to slow down, and scripts need room. A person's own limits on an open project stay.
          if (t?.local) await tester('task.setLimits', { ...engine.task.limits!, maxRequests: 5000, maxRatePerSec: 50 });
        }
      }
      if (box) engine.store.kvSet('appBox', box);
      if (p.minutes) engine.store.kvSet('time', { from: Date.now(), minutes: p.minutes });
      if (p.name) projects.rename(projects.current.id, p.name);
      if (p.source && !engine.store.kvGet<{ path: string }[]>('sources', []).some((s) => s.path === path.resolve(p.source!))) await tester('source.add', { path: path.resolve(p.source), ...(p.origin ? { origin: p.origin } : {}) });
      projects.note(targetOf()); nameProject();
      return info();
    },
    async addScope(p: { target: string }) {
      const t = parseTarget(p.target);
      approvals.check(t);
      if (!engine.scope.include.some((r) => labelOf(r) === t.label && r.scheme === t.rule.scheme)) await tester('scope.set', { ...engine.scope, include: [...engine.scope.include, t.rule] });
      projects.note(targetOf()); nameProject();
      return info();
    },
    /** Narrowing what may be tested needs nobody. */
    async removeScope(p: { target: string }) {
      const t = parseTarget(p.target);
      const include = engine.scope.include.filter((r) => !(labelOf(r) === t.label && r.scheme === t.rule.scheme));
      if (include.length === engine.scope.include.length) throw new Error(`${t.url} is not in scope.`);
      await tester('scope.set', { ...engine.scope, include });
      projects.note(targetOf()); nameProject();
      return info();
    },
    /** A picture or another binary body, to look at. Text is left out: it can hold sessions and keys, which stay in Delicti. */
    body(p: { id: number }) {
      const r = engine.store.getRequest(p.id);
      if (!r) throw new Error(`No request ${p.id}`);
      if (!r.respBody.length) throw new Error(`The reply to request ${p.id} has no body.`);
      if (looksText(r.respBody, r.mime)) throw new Error(`The reply to request ${p.id} is text. Read it with: call traffic_get id=${p.id}`);
      return { mime: r.mime, data: r.respBody.toString('base64') };
    },
    via: () => ({ url: door.url }),
    jobs: () => engine.jobList,
    output: (p: { what: string; from?: number }) => engine.outputOf(String(p.what), Number(p.from) || 0),
    /** Looking less up needs nobody. Looking things up again is for a person. */
    async offline() { await tester('recon.setOnline', { on: false }); return info(); },
    async depth(p: { depth: string }) { await tester('task.setDepth', { depth: p.depth }); return info(); },
    // The command asks the person to type before it sends any of these.
    async limit(p: { maxRequests: number }) { await tester('task.setLimits', { ...engine.task.limits!, maxRequests: p.maxRequests }); return engine.task; },
    async steer(p: { text: string }) { return tester('task.steer', { text: p.text }); },
    feed: (p: { after?: number }) => feed(engine, Number(p.after) || 0),
    async lookups() { await tester('recon.setOnline', { on: true }); return info(); },
    async changeOthers(p: { on: boolean }) { await tester('task.setChangeOthers', { on: p.on }); return {}; },
    async splitCrash(p: { crashId: number }) { await tester('native.split', p); return {}; },
    async reviewCrash(p: { findingId: number; reject?: string; severity?: string }) { await tester('native.review', p.reject !== undefined ? { findingId: p.findingId, decision: 'reject', note: p.reject } : { findingId: p.findingId, decision: 'confirm', inputReachesIt: true, programIsCorrect: true, ...(p.severity ? { severity: p.severity } : {}) }); return {}; },
    async decide(p: { id: number; approve: boolean }) { await tester('approvals.decide', p); return {}; },
    stop() { setTimeout(() => { void stop(); }, 50); return {}; },
  };

  tokens.revoke(CLIENT);
  const token = tokens.create(CLIENT);
  const mcp = new McpServer(engine, tokens, async (client, op, params) => {
    lastUse = Date.now();
    if (client !== CLIENT) throw new Error('Only the delicti command may do this.');
    const fn = Object.hasOwn(ops, op) ? ops[op] : null;
    if (!fn) throw new Error(`Unknown operation: ${op}`);
    if (!active && !['info', 'open', 'stop'].includes(op)) throw new Error('No test is open. Run start first.');
    return fn(params ?? {});
  }, () => { lastUse = Date.now(); return active; });

  const door = new ScriptDoor(engine, CLIENT, () => { lastUse = Date.now(); return active; });
  let stopping = false;
  const idle = setInterval(() => { if (Date.now() - lastUse > idleMs) void stop(); }, Math.min(60_000, idleMs));
  idle.unref();
  async function stop() {
    if (stopping) return;
    stopping = true;
    clearInterval(idle);
    for (const r of engine.running.values()) r.cancelled = true;
    tokens.revoke(CLIENT);
    await Promise.race([Promise.all([mcp.stop(), callbacks.stop(), door.stop()]), new Promise((r) => setTimeout(r, 1000))]);
    await engine.endJobs();
    projects.note(targetOf());
    engine.close();
    // Last, because the stop command waits for it, and a new start may follow right after.
    fs.rmSync(infoFile(dataDir), { force: true });
    release!();
    onStop();
  }

  await mcp.start(0);
  await callbacks.start(0);
  await door.start();
  // Delicti must not end up testing itself.
  engine.ownPorts.add(mcp.port!).add(callbacks.port!).add(door.port!);
  const file = infoFile(dataDir);
  fs.writeFileSync(`${file}.tmp`, JSON.stringify({ pid: process.pid, port: mcp.port, token, started: Date.now(), root: process.cwd() }), { mode: 0o600 });
  fs.renameSync(`${file}.tmp`, file);
  return { stop, engine, port: mcp.port! };
}
