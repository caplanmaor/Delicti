import fs from 'node:fs';
import path from 'node:path';
import { Callbacks } from '../core/aiPack.js';
import { Engine } from '../core/engine.js';
import { reportOf, SEVERITIES, severityOf } from '../core/report.js';
import { TESTER } from '../core/types.js';
import { coverageOf } from '../core/coverage.js';
import { ANTHROPIC_PRICES, BuiltInAgent, type Provider } from '../main/agent.js';
import { Approvals, checkCiCode, parseTarget, UsageError } from './targets.js';

export interface RunOptions {
  target: string; provider?: string; model?: string; accounts?: string; source?: string; depth: string; out?: string;
  maxSpend: number; maxRequests: number; minutes: number; failOn: string;
}

/** One unattended test with the built-in agent, for CI. Exit code: 0 nothing at or above the level, 4 findings, 1 did not finish. */
export async function run(dataDir: string, o: RunOptions, print: (s: string) => void): Promise<number> {
  const t = parseTarget(o.target);
  if (process.env.CI) checkCiCode(process.env.DELICTI_APPROVAL, t); else new Approvals(dataDir).check(t);
  if (!(o.maxSpend > 0) || !(o.minutes > 0) || !Number.isInteger(o.maxRequests) || o.maxRequests < 1) throw new UsageError('The limits must be more than zero.');
  if (!['quick', 'thorough'].includes(o.depth)) throw new UsageError('--depth is quick or thorough.');
  if (!(SEVERITIES as readonly string[]).includes(o.failOn)) throw new UsageError(`--fail-on is one of: ${SEVERITIES.join(', ')}.`);
  if (o.provider && !['anthropic', 'openrouter'].includes(o.provider)) throw new UsageError('--provider is anthropic or openrouter.');

  // A folder of its own: it can run next to an open test, and nothing is carried over from an earlier run.
  const dir = path.join(dataDir, 'runs', new Date().toISOString().replace(/[:.]/g, '-'));
  fs.mkdirSync(dir, { recursive: true });
  const engine = new Engine(path.join(dir, 'run.delicti'));
  const callbacks = new Callbacks(engine);
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const agent = new BuiltInAgent(engine, dir);
    if (o.provider) agent.setProvider(o.provider as Provider);
    if (o.model) agent.setModel(o.model);
    const { provider, model, hasKey } = agent.settings();
    if (!hasKey) throw new UsageError(`Set ${o.provider === 'anthropic' ? 'ANTHROPIC_API_KEY' : o.provider ? 'OPENROUTER_API_KEY' : 'ANTHROPIC_API_KEY or OPENROUTER_API_KEY'} in the environment. The run uses your own key.`);
    if (provider === 'anthropic' && !ANTHROPIC_PRICES[model]) throw new UsageError(`The price of ${model} is not known, so the spend limit would not work. Pick one of: ${Object.keys(ANTHROPIC_PRICES).join(', ')}.`);
    await callbacks.start(0);
    engine.ownPorts.add(callbacks.port!);
    const set = async (name: string, params: unknown) => { const r = await engine.dispatch(TESTER, name, params); if (r.status !== 'ok') throw new Error(`${name}: ${r.message}`); };
    await set('scope.set', { include: [t.rule], exclude: [] });
    await set('task.setLimits', { maxRequests: o.maxRequests, maxRatePerSec: 10, maxSpendUsd: o.maxSpend });
    await set('task.setDepth', { depth: o.depth });
    if (o.source) await set('source.add', { path: path.resolve(o.source) });

    print(`Testing ${t.url} with ${model}, ${o.depth}. At most $${o.maxSpend}, ${o.maxRequests} requests and ${o.minutes} minutes.`);
    let shown = 0, late = false;
    engine.on('event', () => { for (const c of agent.chat()) if (c.id > shown) { shown = c.id; if (c.role === 'agent') print(`- ${c.text.split('\n')[0].slice(0, 200)}`); } });
    timer = setTimeout(() => { late = true; agent.stop(); }, o.minutes * 60_000);
    await agent.say(`Test ${t.url}.${o.accounts ? ` Accounts: ${o.accounts}.` : ''}`);

    const notes = agent.chat().filter((c) => c.role === 'note').map((c) => c.text);
    const cut = late ? `Out of time after ${o.minutes} minutes.` : notes.findLast((n) => /^(Agent stopped|Stopped|Paused|Add )/.test(n)) ?? (engine.task.used.requests >= o.maxRequests ? 'The request limit is used up.' : null);
    const findings = engine.store.listFindings().filter((f) => f.status === 'confirmed');
    const bad = findings.filter((f) => SEVERITIES.indexOf(severityOf(f)) <= SEVERITIES.indexOf(o.failOn as (typeof SEVERITIES)[number]));
    const report = path.resolve(o.out ?? path.join(dir, 'report.md'));
    fs.writeFileSync(report, `${reportOf(engine)}${cut ? `\nThis test did not finish: ${cut}\n` : ''}`, 'utf8');
    const c = coverageOf(engine);
    print(`\n${findings.length ? `${findings.length} confirmed finding${findings.length === 1 ? '' : 's'}:` : 'No confirmed findings.'}`);
    for (const f of findings) print(`  ${severityOf(f).padEnd(8)} ${f.title}`);
    print(`${c.made} of ${c.total} checks made. ${engine.task.used.requests} requests, $${engine.task.used.spendUsd.toFixed(2)}.\nReport: ${report}`);
    if (cut) print(`DID NOT FINISH: ${cut}`);
    else if (!engine.task.used.requests) print('DID NOT FINISH: the agent sent no request.');
    return bad.length ? 4 : cut || !engine.task.used.requests ? 1 : 0;
  } finally {
    clearTimeout(timer);
    await callbacks.stop();
    engine.close();
  }
}
