// Runs the built-in agent against the practice apps in scripts/vuln-lab.mjs and scores what it reports.
// See the README. Everything it needs is copied to a temporary folder: your own projects and settings are not touched.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { parseArgs } from 'node:util';
import { app, safeStorage } from 'electron';
import { Callbacks, Engine, TESTER } from '../core/index.js';
import { ANTHROPIC_PRICES, BuiltInAgent, type Provider } from '../main/agent.js';
import { startLab } from './lab.js';
import { APPS, score, TRUTH_VERSION, type LabApp, type Score } from './score.js';

const HELP = `npm run bench -- [options]
  --app notes|desk|all     which practice app (all)
  --runs N                 how many times each, at the same time, 1 to 5 (1)
  --provider openrouter|anthropic, --model ID   (what the app is set to)
  --depth thorough|quick   (thorough)
  --max-spend USD          for each app in each run (1)
  --minutes N              for each app in each run (20)
  --dry-run                a stand-in model that does nothing: checks the setup, spends nothing`;

interface Outcome extends Score { app: string; run: number; requests: number; spendUsd: number; seconds: number; steps: number; ended: string }

async function runOne(lab: LabApp, run: number, o: { root: string; out: string; dataDir: string; provider?: Provider; model?: string; depth: string; maxSpend: number; minutes: number }): Promise<Outcome> {
  const servers = await startLab(o.root);
  const engine = new Engine(path.join(o.out, `${lab.id}-${run}.delicti`));
  const callbacks = new Callbacks(engine);
  const started = Date.now();
  let timedOut = false;
  try {
    await callbacks.start(0);
    const port = servers.ports[lab.id];
    const set = async (name: string, params: unknown) => { const r = await engine.dispatch(TESTER, name, params); if (r.status !== 'ok') throw new Error(`${name}: ${r.message}`); };
    await set('scope.set', { include: [{ host: '127.0.0.1', port }], exclude: [] });
    await set('task.setLimits', { maxRequests: 500, maxRatePerSec: 50, maxSpendUsd: o.maxSpend });
    await set('task.setDepth', { depth: o.depth });
    const agent = new BuiltInAgent(engine, o.dataDir, safeStorage);
    const timer = setTimeout(() => { timedOut = true; agent.stop(); }, o.minutes * 60_000);
    await agent.say(`Test http://127.0.0.1:${port}. Accounts: ${lab.accounts}.`);
    clearTimeout(timer);
    const notes = agent.chat().filter((c) => c.role === 'note').map((c) => c.text);
    const ended = timedOut ? `Out of time after ${o.minutes} minutes` : notes.findLast((t) => /^(Agent stopped|Stopped|Paused|Add )/.test(t)) ?? 'Finished';
    // The model could not be reached or refused the key: that says nothing about how well the agent tests.
    if (ended.startsWith('Agent stopped')) throw new Error(`${lab.id} run ${run}, after ${engine.task.used.requests} requests and $${engine.task.used.spendUsd.toFixed(3)}: ${ended}`);
    return { app: lab.id, run, ...score(engine, lab), requests: engine.task.used.requests, spendUsd: engine.task.used.spendUsd, seconds: Math.round((Date.now() - started) / 1000), steps: agent.chat().filter((c) => c.role === 'action').length, ended };
  } finally {
    await callbacks.stop();
    engine.close();
    servers.stop();
  }
}

function summary(all: Outcome[], head: string): string {
  const out = [head, ''];
  for (const lab of APPS) {
    const runs = all.filter((r) => r.app === lab.id);
    if (!runs.length) continue;
    out.push(`${lab.id}: ${runs.map((r) => `${r.points}/${r.max}`).join(', ')}`);
    lab.planted.forEach((p, i) => {
      const n = (k: string) => runs.filter((r) => r.planted[i].result === k).length;
      out.push(`  ${p.name}: proven ${n('proven')}, claimed ${n('claimed')}, missed ${n('missed')}${p.kinds.length ? '' : ' (no proof rule, a claim is full marks)'}${p.optional ? ' (not counted)' : ''}`);
    });
    for (const r of runs) {
      out.push(`  run ${r.run}: ${r.requests} requests, $${r.spendUsd.toFixed(3)}, ${r.seconds} s, ${r.steps} actions. ${r.ended}`);
      for (const f of r.falseAlarms) out.push(`    FALSE ALARM${f.proven ? ' (confirmed)' : ''} on ${f.name}: ${f.text.slice(0, 200)}`);
      for (const u of r.unlisted) out.push(`    Not on the list, check by hand: ${u}`);
    }
  }
  if (all.length && all.every((r) => r.run === 1)) out.push('', 'One run says little: results vary from run to run. Use --runs 3 or more before comparing two versions.');
  return out.join('\n');
}

async function main(): Promise<number> {
  const { values: v } = parseArgs({
    args: process.argv.slice(process.argv.findIndex((a) => /bench\.js$/.test(a)) + 1), strict: true,
    options: { app: { type: 'string', default: 'all' }, runs: { type: 'string', default: '1' }, provider: { type: 'string' }, model: { type: 'string' }, depth: { type: 'string', default: 'thorough' }, 'max-spend': { type: 'string', default: '1' }, minutes: { type: 'string', default: '20' }, 'dry-run': { type: 'boolean', default: false }, help: { type: 'boolean', default: false } },
  });
  if (v.help) { console.log(HELP); return 0; }
  const runs = Number(v.runs), maxSpend = Number(v['max-spend']), minutes = Number(v.minutes);
  const labs = APPS.filter((a) => v.app === 'all' || a.id === v.app);
  if (!labs.length || !Number.isInteger(runs) || runs < 1 || runs > 5 || !(maxSpend > 0) || !(minutes > 0) || !['thorough', 'quick'].includes(v.depth) || (v.provider && !['openrouter', 'anthropic'].includes(v.provider))) throw new Error(`Bad option.\n${HELP}`);

  const root = process.cwd();
  // Only what is needed to use the saved key: the key stays encrypted for this Windows, macOS or Linux user, and the copy is removed at the end.
  const dataDir = app.getPath('userData');
  await app.whenReady();
  if (v['dry-run']) {
    process.env.OPENROUTER_API_KEY = 'dry-run'; v.provider = 'openrouter'; v.model = 'dry-run';
    globalThis.fetch = async () => new Response(JSON.stringify({ choices: [{ message: { content: 'Nothing done.' }, finish_reason: 'stop' }] }));
  }
  const probe = new Engine(path.join(dataDir, 'probe.delicti'));
  const setup = new BuiltInAgent(probe, dataDir, safeStorage);
  if (v.provider) setup.setProvider(v.provider as Provider);
  if (v.model) setup.setModel(v.model);
  const { provider, model, hasKey } = setup.settings();
  probe.close();
  if (!hasKey) throw new Error(`No ${provider} key. Save one in Delicti under Settings, or set ${provider === 'anthropic' ? 'ANTHROPIC_API_KEY' : 'OPENROUTER_API_KEY'}.`);
  if (provider === 'anthropic' && !ANTHROPIC_PRICES[model]) throw new Error(`The price of ${model} is not known, so the spend limit would not work. Pick one of: ${Object.keys(ANTHROPIC_PRICES).join(', ')}.`);

  const git = (...a: string[]) => { try { return execFileSync('git', a, { cwd: root, encoding: 'utf8', windowsHide: true }).trim(); } catch { return ''; } };
  const version = `${git('rev-parse', '--short', 'HEAD') || 'unknown'}${git('status', '--porcelain') ? ' with uncommitted changes' : ''}`;
  const out = path.join(root, 'bench-results', new Date().toISOString().replace(/[:.]/g, '-'));
  fs.mkdirSync(out, { recursive: true });
  const head = `${provider} ${model}, depth ${v.depth}, list version ${TRUTH_VERSION}, Delicti ${version}`;
  console.log(`${head}\nUp to $${(maxSpend * runs * labs.length).toFixed(2)} in all. Running...`);
  const jobs = labs.flatMap((lab) => Array.from({ length: runs }, (_, i) => runOne(lab, i + 1, { root, out, dataDir, depth: v.depth, maxSpend, minutes }).then((r) => { console.log(`${lab.id} run ${i + 1} done: ${r.points}/${r.max}`); return r; })));
  const settled = await Promise.allSettled(jobs);
  const done = settled.flatMap((s) => (s.status === 'fulfilled' ? [s.value] : []));
  const failed = settled.flatMap((s) => (s.status === 'rejected' ? [String(s.reason?.message ?? s.reason)] : []));
  const text = `${summary(done, head)}${failed.length ? `\n\n${failed.length} run(s) did not work and are not counted:\n${failed.join('\n')}` : ''}`;
  fs.writeFileSync(path.join(out, 'results.json'), JSON.stringify({ provider, model, depth: v.depth, truthVersion: TRUTH_VERSION, version, runs: done, failed }, null, 2));
  fs.writeFileSync(path.join(out, 'summary.txt'), text);
  console.log(`\n${text}\n\nSaved in ${path.relative(root, out)}`);
  return failed.length ? 1 : 0;
}

const real = path.join(app.getPath('appData'), 'delicti');
const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-bench-'));
for (const f of ['Local State', 'openrouter.key', 'anthropic.key', 'agent.json']) if (fs.existsSync(path.join(real, f))) fs.copyFileSync(path.join(real, f), path.join(temp, f));
app.setPath('userData', temp);
main().catch((err) => { console.error(err instanceof Error ? err.message : err); return 1; }).then((code) => {
  for (const f of ['openrouter.key', 'anthropic.key']) fs.rmSync(path.join(temp, f), { force: true });
  // Electron still holds some of its own files here until it has quit; what cannot be removed now holds no key.
  try { fs.rmSync(temp, { recursive: true, force: true }); } catch { /* in use */ }
  app.exit(code);
});
