// The delicti command. An agent or a person uses it to test an app from a terminal, without the desktop app.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline/promises';
import { parseArgs, type ParseArgsConfig } from 'node:util';
import { INSTRUCTIONS } from '../core/mcp.js';
import { plain, recipeText } from '../core/native/recipe.js';
import type { ActionResult } from '../core/types.js';
import { Client } from './client.js';
import { startDaemon } from './daemon.js';
import { run } from './run.js';
import { Approvals, ciCode, launcher, NeedsPerson, parseTarget, UsageError } from './targets.js';

const HELP = `Delicti: test a web app for security problems from the terminal.

Start and stop
  start <address>        begin a test, or go on with an earlier one. This computer needs a port: http://localhost:3000
      --new              a new project instead of the earlier one      --name <text>
      --source <folder>  source code of the target, for you to read    --depth quick|thorough
  start --source <folder>           C or C++ code only, with nothing to send requests to
  status                 what is open, what was found and what is left
  stop                   close the test. Everything is kept
  scope add|remove <address>

Test
  send <method> <address or path>   send one request
      --as <user>        with a test user's session                    -H 'Name: value' (repeat)
      --json <text>, --data <text>  the body. Use - to read it from standard input or @file to read a file
      --lead <id>, --reason <text>
      --full             every header, and a long body whole
  user <name> --from <request id> --marker <text>   make a test user from the request that signed them in.
                         A marker is something only they own, such as their email
  access-test <request ids> --owner <user> --other <user>   can one user reach what belongs to the other?
      --unsafe           also requests that change data                --lead <id>
  coverage [--all]       which checks were made on each endpoint, and which are left
  findings [id]          what was proved
  report [--out <file>]  a Markdown report

C and C++ code (needs Docker)
  build <recipe.json>    build the source in a sealed container. The first time, a person allows it
  replay <program> <input file>     run one input in clean containers and see whether it crashes every time
  fuzz <program>         look for inputs that crash it      --minutes 5  --seeds <file or folder in the source>
  crashes [id]           what crashed      --save <file>  the input that did it

Everything else
  guide                  how to test with Delicti. Agents: read this first
      guide ai           the part on AI assistants and WebSockets
  tools [name]           every tool, or one tool with its parameters
  call <tool> [name=value ...]      use any tool. Or one JSON object, - for standard input, or @file
  run <address>          an unattended test by the built-in agent with your own API key, for CI. See: run --help
  app                    open the desktop app on these projects

For a person, in a terminal of their own
  approve <address> [--days 1]      allow a target that is not on this computer
      --ci               print an approval for CI instead
  approve request <id>   let one waiting request through      approve requests <number>   raise the request limit
  approve crash <finding id>        confirm a reproduced crash after checking it      --reject <why>
  approve change-others  let agents change records they did not create

Exit codes: 0 done, 1 failed, 2 wrong use, 3 a person has to act, 4 findings (run only).
Data is kept in ~/.delicti, or in the folder named by DELICTI_HOME.`;

const RUN_HELP = `run <address>: an unattended test by the built-in agent.
  --accounts <text>      such as "alice / pass and bob / pass", - for standard input, or @file. Or DELICTI_ACCOUNTS
  --provider anthropic|openrouter, --model <id>
  --max-spend <usd> (2)  --max-requests <n> (500)  --minutes <n> (30)  --depth quick|thorough (thorough)
  --source <folder>      --out <report file>       --fail-on critical|high|medium|low|info (low)
The key comes from ANTHROPIC_API_KEY or OPENROUTER_API_KEY and the model provider charges it.
Exit codes: 0 no finding at that level, 4 findings, 1 the test did not finish.
In CI, a target that is not on the same machine needs DELICTI_APPROVAL. Make it with: approve <address> --ci --days 30`;

const say = (s: string) => process.stdout.write(`${s}\n`);
const home = () => path.resolve(process.env.DELICTI_HOME || path.join(os.homedir(), '.delicti'));
const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`;

function parse<T extends NonNullable<ParseArgsConfig['options']>>(args: string[], options: T) {
  try { return parseArgs({ args, options, allowPositionals: true, strict: true }); } catch (err) { throw new UsageError((err as Error).message); }
}
const int = (s: string | undefined, what: string): number => { const n = Number(s); if (!s || !Number.isInteger(n) || n < 1) throw new UsageError(`${what} must be a whole number above zero.`); return n; };
/** A value given directly, from a file with @, or from standard input with -. Keeps passwords out of the shell history. */
async function value(v: string): Promise<string> {
  if (v === '-') { const c: Buffer[] = []; for await (const b of process.stdin) c.push(b as Buffer); return Buffer.concat(c).toString('utf8').replace(/^\uFEFF/, ''); }
  if (v.startsWith('@')) { try { return fs.readFileSync(v.slice(1), 'utf8').replace(/^\uFEFF/, ''); } catch { throw new UsageError(`Cannot read ${v.slice(1)}.`); } }
  return v;
}

/** Git Bash on Windows turns /api/me into C:/Program Files/Git/api/me before this program sees it. */
const unmangle = (s: string) => { const m = process.env.MSYSTEM ? /^[A-Z]:\/(?:[^/]+\/)*?(?:Git|PortableGit|msys64)\/(.*)$/i.exec(s) : null; return m ? `/${m[1]}` : s; };

/** Turns an outcome other than "ok" into a message that says who has to do what. */
function need<T = any>(r: ActionResult): T {
  if (r.status === 'ok') return r.result as T;
  const msg = r.message ?? r.status;
  if (r.status === 'needs_approval') throw new NeedsPerson(`${msg}\nA person can allow it with: ${launcher()} approve request ${r.approvalId}\nThen run the same command again with --approval ${r.approvalId}.`);
  if (/^Out of scope/.test(msg)) throw new NeedsPerson(`${msg}\nOnly add a target you were asked to test: scope add <address>.`);
  if (/^Request limit reached/.test(msg)) throw new NeedsPerson(`${msg}\nA person can raise it with: ${launcher()} approve requests <number>`);
  throw new Error(/allow such changes in Settings/.test(msg) ? `${msg.replace(/ The tester can send this.*$/, '')}\nIf the data in this target does not matter, a person can allow such changes with: ${launcher()} approve change-others` : msg);
}
/** Without this, a person's approval could be typed by the program that needs it. */
async function confirm(what: string, word: string): Promise<void> {
  if (!process.stdin.isTTY || !process.stdout.isTTY) throw new NeedsPerson('Only a person can do this, by typing in a terminal of their own. It does not work from an agent or a script.');
  say(what);
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const typed = (await rl.question(`\nType ${word} to allow it: `)).trim();
  rl.close();
  if (typed !== word) throw new Error('Not allowed. Nothing was changed.');
}

const c = new Client(home());
const findingLine = (f: any) => `  ${String(f.id).padStart(3)}  ${f.status === 'confirmed' ? 'confirmed   ' : 'needs review'}  ${f.title}`;

async function status() {
  const i = await c.running();
  if (!i?.active) { say('No test is open. Start one with: start http://localhost:3000'); return; }
  const [task, cov, found] = [need(await c.call('task_get')), need(await c.call('leads_coverage')), need<any[]>(await c.call('findings_list'))];
  say(`Testing ${i.scope.join(', ') || `the code of ${i.sources.join(', ')}`} (${i.depth}). Project: ${i.project.name}`);
  say(`Requests: ${task.used.requests} of ${task.limits.maxRequests}. Checks made: ${cov.made} of ${cov.total}.`);
  say(found.length ? `Findings:\n${found.map(findingLine).join('\n')}` : 'Findings: none yet.');
  const last = need<any>(await c.call('traffic_list', { limit: 3 }));
  const recent = (Array.isArray(last) ? last : last.requests ?? last.rows ?? []) as any[];
  if (recent.length === 3 && recent.every((r) => r.status === null)) say('The last 3 requests got no answer: the target may have stopped.');
  if (!i.scope.length) say('There is only code here, and nothing to send requests to. Begin with: build <recipe.json>. What goes in it: tools native_build');
  else if (!cov.total && !cov.left.length) say('Nothing was sent yet. Begin with: send GET /');
  else say(cov.left.length ? `Left to do: ${cov.left.join(', ')}. See: coverage` : 'Nothing is left on the list of checks.');
  const wait = need<any[]>(await c.call('approvals_list', { status: 'pending' }));
  if (wait.length) say(`Waiting for a person: ${wait.map((a) => `request ${a.id} (${a.why})`).join('; ')}`);
}

async function coverage(all: boolean) {
  const v = need(await c.call('leads_coverage', { all: true }));
  if (!v.rows.length) { say('Nothing to check yet: send a request first.'); return; }
  const word: Record<string, string> = { found: 'FINDING', done: 'checked', open: 'OPEN', na: '-' };
  const show = (x: any) => (x.look ? 'LOOK' : word[x.state]);
  const rows = v.rows.filter((r: any) => all || Object.values<any>(r.checks).some((x) => x.state === 'open' || x.state === 'found' || x.look));
  const w = Math.min(60, Math.max(8, ...rows.map((r: any) => r.path.length)));
  const names = Object.entries<string>(v.checks);
  say(`${v.made} of ${v.total} checks made.\n`);
  if (rows.length) {
    say([''.padEnd(w), ...names.map(([, n]) => n)].join('  '));
    for (const r of rows) say([r.path.padEnd(w), ...names.map(([k, n]) => show(r.checks[k]).padEnd(n.length))].join('  ').trimEnd());
  }
  const extra = v.rows.flatMap((r: any) => names.filter(([k]) => r.checks[k].look || r.checks[k].cannot).map(([k, n]) => `  ${n}, ${r.path}: ${r.checks[k].why}`));
  if (extra.length) say(`\nLook closer, or could not be checked:\n${extra.slice(0, 30).join('\n')}`);
  say(v.next ? `\nNext. ${v.next}` : '\nNothing is left on this list. Checked means the test ran and nothing was proved, not that the endpoint is safe.');
}

const NEAR = 'The same problem is often repeated next to it. Run coverage and do those checks first.';

/** Headers that say nothing about the app. Left out of what `send` prints, and counted, so nobody thinks they were not there. */
const QUIET = /^(date|connection|keep-alive|transfer-encoding|content-length|permissions-policy):/i;
function shortHead(response: string): string {
  const end = response.indexOf('\r\n\r\n');
  if (end < 0) return response;
  const lines = response.slice(0, end).split('\r\n'), kept = lines.filter((l) => !QUIET.test(l)), n = lines.length - kept.length;
  return `${kept.join('\n')}${n ? `\n(${n} more header${n === 1 ? '' : 's'}: --full)` : ''}\n\n${response.slice(end + 4)}`;
}

async function send(args: string[]) {
  const { values: v, positionals: [method, where] } = parse(args, { as: { type: 'string' }, header: { type: 'string', short: 'H', multiple: true }, json: { type: 'string' }, data: { type: 'string' }, lead: { type: 'string' }, reason: { type: 'string' }, full: { type: 'boolean' }, approval: { type: 'string' } });
  if (!method || !where) throw new UsageError('send <method> <address or path>, such as: send GET /api/me --as alice');
  if (!/^[A-Za-z]+$/.test(method)) throw new UsageError(`"${method}" is not a method.`);
  if (v.json !== undefined && v.data !== undefined) throw new UsageError('Give --json or --data, not both.');
  let address = where;
  if (!/^https?:\/\//i.test(where)) {
    const p = unmangle(where);
    if (!p.startsWith('/')) throw new UsageError('Give a full address, or a path that starts with /.');
    const inc = need<any>(await c.call('scope_get')).scope.include;
    if (inc.length !== 1) throw new UsageError('More than one target is in scope, so give the full address.');
    address = `${inc[0].scheme ?? 'http'}://${inc[0].host}:${inc[0].port}${p}`;
  }
  // The path is sent as written: new URL() would tidy away ../ and other things worth testing.
  const m = /^(https?):\/\/([^/?#]+)([^#]*)$/i.exec(address);
  if (!m) throw new UsageError(`"${address}" is not an address.`);
  const u = new URL(`${m[1]}://${m[2]}`), scheme = u.protocol === 'https:' ? 'https' : 'http';
  const target = { scheme, host: u.hostname, port: Number(u.port) || (scheme === 'https' ? 443 : 80) };
  const body = v.json !== undefined ? await value(v.json) : v.data !== undefined ? await value(v.data) : '';
  if (v.json !== undefined) { try { JSON.parse(body); } catch { throw new UsageError('--json is not valid JSON. If the shell removed the quotes, put it in a file and use --json @file.'); } }
  const heads = v.header ?? [];
  const bad = heads.find((h) => !/^[^:\s]+:/.test(h) || /[\r\n]/.test(h));
  if (bad) throw new UsageError(`"${bad}" is not a header. Write it as 'Name: value'.`);
  const has = (n: string) => heads.some((h) => h.toLowerCase().startsWith(`${n}:`));
  const lines = [`${method.toUpperCase()} ${m[3].startsWith('/') ? m[3] : `/${m[3]}`} HTTP/1.1`, ...(has('host') ? [] : [`Host: ${u.host}`]), ...heads,
    ...(body && !has('content-type') ? [`Content-Type: ${v.json !== undefined ? 'application/json' : 'application/x-www-form-urlencoded'}`] : []), ...(has('connection') ? [] : ['Connection: close'])];
  const r = need(await c.call('sender_request', { target, raw: `${lines.join('\r\n')}\r\n\r\n${body}`, as: v.as, reason: v.reason ?? 'Sent from the command line', ...(v.lead ? { leadId: int(v.lead, '--lead') } : {}), ...(v.approval ? { approvalId: int(v.approval, '--approval') } : {}) }));
  if (r.status === null || r.status === undefined) {
    say(`request ${r.id}: no answer (${r.error || 'the connection failed'})${r.identity ? `, as ${r.identity}` : ''}\nIf this keeps happening, the target may have stopped. If it stopped right after a request of yours, that request may be the cause: note it.`);
    return 1;
  }
  say(`request ${r.id}: ${r.status}, ${r.durationMs ?? 0} ms${r.identity ? `, as ${r.identity}` : ''}\n`);
  const text = v.full ? String(r.response ?? '') : shortHead(String(r.response ?? ''));
  say(v.full || text.length <= 6000 ? text : `${text.slice(0, 6000)}\n[cut at 6000 of ${text.length} characters. Use --full, or: call traffic_get id=${r.id}]`);
}

async function accessTest(args: string[]) {
  const { values: v, positionals } = parse(args, { owner: { type: 'string' }, other: { type: 'string' }, unsafe: { type: 'boolean' }, lead: { type: 'string' }, reason: { type: 'string' } });
  if (!v.owner || !v.other || !positionals.length) throw new UsageError('access-test <request ids> --owner alice --other bob');
  const r = need(await c.call('access_run', { owner: v.owner, other: v.other, requestIds: positionals.flatMap((p) => p.split(',')).filter(Boolean).map((p) => int(p, 'A request id')), ...(v.unsafe ? { includeUnsafe: true } : {}), reason: v.reason ?? 'Can one test user reach what belongs to the other', ...(v.lead ? { leadId: int(v.lead, '--lead') } : {}) }));
  for (const x of r.results) say(`${x.verdict.toUpperCase().replace('_', ' ')}  ${x.method} ${x.url}\n  ${x.reasons.join(' ')}${x.findingId ? `\n  Finding ${x.findingId}` : ''}`);
  for (const k of ['signedInAgain', 'notReplayed']) if (r[k]) say(String(r[k]));
  if (r.skippedUnsafe) say(`${plural(r.skippedUnsafe, 'request')} skipped: they change data. Add --unsafe for records made in this test.`);
  if (r.results.some((x: any) => x.verdict === 'confirmed')) say(NEAR);
}

/** name=value pairs, so that nothing depends on how a shell treats quotes. A value that reads as JSON is used as JSON. */
async function argsOf(rest: string[]): Promise<Record<string, unknown>> {
  if (!rest.length) return {};
  if (rest.length === 1 && (/^[-@{]/.test(rest[0]))) {
    try { const o = JSON.parse(await value(rest[0])); if (o && typeof o === 'object' && !Array.isArray(o)) return o; } catch (err) { if (err instanceof UsageError) throw err; }
    throw new UsageError('That is not a JSON object. If the shell removed the quotes, use name=value pairs, or put it in a file and use @file.');
  }
  const out: Record<string, unknown> = {};
  for (const p of rest) {
    const i = p.indexOf('=');
    if (i < 1) throw new UsageError(`"${p}" is not name=value.`);
    const raw = unmangle(await value(p.slice(i + 1)));
    try { out[p.slice(0, i)] = JSON.parse(raw); } catch { out[p.slice(0, i)] = raw; }
  }
  return out;
}

const GUIDE = () => `You are using Delicti from a terminal. Commands start with: ${launcher()}
The text below names tools, such as leads_add. Use any of them with: call leads_add title="Orders" endpoint=/api/orders/{id} reason="..."
The commands start, send, user, access-test, coverage, findings and report cover the usual work. Run "tools" for the list and "tools <name>" for parameters.
Where the text says access_run, access-test does it. sender_request is send, access_adoptSession is user, findings_report is report.
A form sign-in is sent with --data, a JSON one with --json. Give both the body in a file, as --data @file, so that passwords stay out of the command.
Examples:
  call findings_proveReflection requestId=12 leadId=3 reason="..."
  call findings_proveStored storeRequestId=12 showRequestId=13 leadId=3 reason="..."
  call leads_update id=3 claim="What the requests showed" reason="..."
  Looking for hidden addresses: put this in a file and use: call bulk_save @file. Then: call bulk_run id=<its id> reason="..."
  {"title":"Hidden paths","target":{"scheme":"http","host":"localhost","port":3000},"raw":"GET /§x§ HTTP/1.1\\r\\nHost: localhost:3000\\r\\nCookie: sid={{secret:...}}\\r\\nConnection: close\\r\\n\\r\\n","type":"sniper","payloadSets":[["api/admin","api/admin/users","api/export"]],"reason":"Look for addresses no page links to"}
A normal test: start, look around with send, sign in each test account with send and make users with user, add leads, test them, run coverage, close what it lists, then report.
If a command ends with exit code 3, a person has to act: tell them exactly what it printed and wait. Never answer for them.

${INSTRUCTIONS.split('\n').filter((l) => !ONLY_AI.test(l)).join('\n')}
- If the app has an AI assistant or uses WebSockets, also read: ${launcher()} guide ai`;
const ONLY_AI = /^- (AI features|WebSockets):/;

async function approve(args: string[]) {
  const { values: v, positionals: [what, id] } = parse(args, { days: { type: 'string' }, ci: { type: 'boolean' }, reject: { type: 'string' } });
  if (!what) throw new UsageError('approve <address>');
  if (what === 'request') {
    const n = int(id, 'The request number');
    const a = need<any[]>(await c.call('approvals_list')).find((x) => x.id === n);
    if (!a) throw new Error(`No waiting request ${n}.`);
    await confirm(`An agent wants to: ${plain(a.reason ?? a.action)}\nIt waits because ${a.why}.\nTool: ${a.action}\n${a.action === 'native.build' ? recipeText(a.params) : plain(JSON.stringify(a.params, null, 2))}`, 'yes');
    await c.control('decide', { id: n, approve: true });
    say(`Request ${n} is allowed once.`);
  } else if (what === 'crash') {
    const n = int(id, 'The finding number'), f = need<any>(await c.call('findings_get', { id: n }));
    await confirm(v.reject !== undefined ? `Reject finding ${n}: ${f.title}\nBecause: ${v.reject}` : `Finding ${n}: ${f.title}\n${plain(f.evidence?.trace ?? '')}\n\nOnly confirm it if you checked both:\n- real outside input can reach this code\n- the test program uses the code the way it is meant to be used`, v.reject !== undefined ? 'reject' : 'confirmed');
    await c.control('reviewCrash', { findingId: n, reject: v.reject });
    say(v.reject !== undefined ? `Finding ${n} is rejected.` : `Finding ${n} is confirmed.`);
  } else if (what === 'requests') {
    const n = int(id, 'The number of requests');
    await confirm(`Agents may send up to ${n} requests in this test, counting those already sent.`, String(n));
    await c.control('limit', { maxRequests: n });
    say('The limit is changed.');
  } else if (what === 'change-others') {
    await confirm('Agents may change and delete records in the target that they did not create. Only do this on a system whose data does not matter.', 'change-others');
    await c.control('changeOthers', { on: true });
    say('Allowed for this project.');
  } else {
    const t = parseTarget(what);
    const days = v.days === undefined ? 1 : int(v.days, '--days');
    if (days > 90) throw new UsageError('An approval lasts 90 days at most.');
    if (t.local) { say(`${t.url} is on this computer, so it needs no approval.`); return; }
    await confirm(`Delicti will send real attack requests to ${t.url} (port ${t.rule.port}) for ${plural(days, 'day')}.\nOnly allow a system you own or have written permission to test.`, t.rule.host);
    if (v.ci) say(`\nSave this as the secret DELICTI_APPROVAL in your CI settings:\n\n${ciCode(t.url, days)}\n`);
    else { new Approvals(home()).add(t.url, days); say(`${t.url} may be tested for ${plural(days, 'day')}.`); }
  }
}

async function openApp() {
  const root = path.resolve(import.meta.dirname, '..', '..');
  if (/[\\/]node_modules[\\/]/.test(root)) throw new Error('The npm package is the command line version only. For the desktop app, see https://github.com/caplanmaor/Delicti. To open these projects in it, run its "app" command.');
  if (!fs.existsSync(path.join(root, 'out', 'main', 'index.js'))) throw new Error(`The desktop app is not built. In ${root} run: npm run build`);
  if (await c.stop()) say('The open test was closed, so the app can use its project.');
  const electron = createRequire(path.join(root, 'package.json'))('electron') as unknown as string;
  spawn(electron, [root, `--user-data-dir=${home()}`], { detached: true, stdio: 'ignore' }).unref();
  say('Opening the desktop app.');
}

const commands: Record<string, (args: string[]) => Promise<unknown> | unknown> = {
  async start(args) {
    const { values: v, positionals: [target] } = parse(args, { new: { type: 'boolean' }, name: { type: 'string' }, source: { type: 'string' }, depth: { type: 'string' } });
    if (v.depth && !['quick', 'thorough'].includes(v.depth)) throw new UsageError('--depth is quick or thorough.');
    if (v.source && !fs.existsSync(v.source)) throw new UsageError(`There is no folder ${v.source}.`);
    // Asked here as well, so that nothing is started for a target nobody allowed.
    if (target) new Approvals(home()).check(parseTarget(target));
    const was = !!(await c.running())?.active;
    await c.ensure();
    try { await c.control('open', { target, fresh: v.new, name: v.name, source: v.source && path.resolve(v.source) }); } catch (err) { if (!was) await c.stop(); throw err; }
    if (v.depth) await c.control('depth', { depth: v.depth });
    await status();
    if (!was) say(`\nNew to Delicti? Read: ${launcher()} guide`);
  },
  status,
  async stop() { say((await c.stop()) ? 'Stopped. Run start to go on later.' : 'No test was open.'); },
  async scope(args) {
    const { positionals: [op, target] } = parse(args, {});
    if (op && (!['add', 'remove'].includes(op) || !target)) throw new UsageError('scope add <address>, or scope remove <address>');
    if (op === 'add') new Approvals(home()).check(parseTarget(target));
    const i = await c.control(op === 'add' ? 'addScope' : op === 'remove' ? 'removeScope' : 'info', { target });
    say(`In scope: ${i.scope.join(', ') || 'nothing'}`);
  },
  send,
  async user(args) {
    const { values: v, positionals: [name] } = parse(args, { from: { type: 'string' }, marker: { type: 'string', multiple: true } });
    if (!name) { const ids = need<any>(await c.call('access_identities')); say(JSON.stringify(ids, null, 2)); return; }
    if (!v.from) throw new UsageError('user alice --from <request id> --marker alice@example.com');
    need(await c.call('access_adoptSession', { name, requestId: int(v.from, '--from'), ...(v.marker ? { markers: v.marker } : {}), reason: `Test user ${name}` }));
    say(`${name} is ready. Send as them with: send GET / --as ${name}${v.marker ? '' : '\nNo marker was given. Add one with --marker, such as their email: without it nothing can be proved.'}`);
  },
  'access-test': accessTest,
  async build(args) {
    const { values: v, positionals: [file] } = parse(args, { reason: { type: 'string' }, lead: { type: 'string' }, approval: { type: 'string' } });
    if (!file) throw new UsageError('build <recipe.json>. What goes in it: tools native_build');
    let recipe: Record<string, unknown>;
    try { recipe = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (err) { throw new UsageError(`${file} could not be read as JSON: ${(err as Error).message}`); }
    const { buildId } = need(await c.call('native_build', { ...recipe, reason: v.reason ?? 'Build the source', ...(v.lead ? { leadId: int(v.lead, '--lead') } : {}), ...(v.approval ? { approvalId: int(v.approval, '--approval') } : {}) }));
    say(`Build ${buildId} started. The first one also prepares the compilers, which takes a few minutes.`);
    for (;;) {
      const b = need(await c.call('native_builds', { id: buildId, waitSeconds: 60, logLines: 60 }));
      if (b.status === 'running') continue;
      say(b.status === 'ok' ? `Build ${buildId}: ${b.why}` : `${b.log}\n\nBuild ${buildId} failed. ${b.why}`);
      return b.status === 'ok' ? 0 : 1;
    }
  },
  async replay(args) {
    const { values: v, positionals: [program, file] } = parse(args, { build: { type: 'string' }, runs: { type: 'string' }, reason: { type: 'string' }, lead: { type: 'string' } });
    if (!program || !file) throw new UsageError('replay <program> <input file>');
    if (!fs.existsSync(file)) throw new UsageError(`There is no file ${file}.`);
    const r = need(await c.call('native_replay', { program, base64: fs.readFileSync(file).toString('base64'), reason: v.reason ?? `Replay ${path.basename(file)}`, ...(v.build ? { buildId: int(v.build, '--build') } : {}), ...(v.runs ? { runs: int(v.runs, '--runs') } : {}), ...(v.lead ? { leadId: int(v.lead, '--lead') } : {}) }));
    say(`${r.verdict === 'reproduced' ? 'CRASH REPRODUCED, needs review' : r.verdict === 'no-crash' ? 'No crash' : `Not counted (${r.verdict})`}. ${r.why}${r.crashId ? `\nCrash ${r.crashId}${r.findingId ? `, finding ${r.findingId}` : ''}\n\n${r.trace}` : r.output ? `\n\n${r.output}` : ''}`);
  },
  async fuzz(args) {
    const { values: v, positionals: [program] } = parse(args, { minutes: { type: 'string' }, seeds: { type: 'string', multiple: true }, build: { type: 'string' }, reason: { type: 'string' }, lead: { type: 'string' } });
    if (!program) throw new UsageError('fuzz <program> --minutes 5 --seeds tests/data');
    const minutes = v.minutes ? Number(v.minutes) : 5;
    if (!(minutes >= 0.1 && minutes <= 60)) throw new UsageError('--minutes has to be from 0.1 to 60.');
    const { fuzzId, startingInputs } = need(await c.call('native_fuzz', { program, minutes, seeds: ((v.seeds ?? []) as string[]).map(unmangle), reason: v.reason ?? `Fuzz ${program}`, ...(v.build ? { buildId: int(v.build, '--build') } : {}), ...(v.lead ? { leadId: int(v.lead, '--lead') } : {}) }));
    say(`Fuzzing ${program} for ${minutes} minutes from ${plural(startingInputs, 'starting input')}. Run ${fuzzId}.`);
    for (;;) {
      const f = need(await c.call('native_fuzzing', { id: fuzzId, waitSeconds: 30 }));
      if (f.stats) say(`  ${f.stats.seconds}s: ${f.stats.runs.toLocaleString('en')} inputs tried, ${f.stats.perSecond.toLocaleString('en')} a second, ${f.stats.reached} places reached, ${plural(f.stats.crashes, 'crash').replace(/crashs$/, 'crashes')}`);
      if (f.status === 'running') continue;
      say(`${f.log ? `${f.log}\n` : ''}\n${f.status === 'done' ? 'Done.' : 'Failed.'} ${f.why}`);
      for (const x of f.crashes) say(`  crash ${x.id}  ${x.verdict}  ${x.type}${x.at ? ` in ${x.at.fn} (${x.at.file}:${x.at.line})` : ''}${x.findingId ? `, finding ${x.findingId}` : ''}`);
      return f.status === 'done' ? 0 : 1;
    }
  },
  async crashes(args) {
    const { values: v, positionals: [id] } = parse(args, { save: { type: 'string' } });
    if (!id) { const all = need<any[]>(await c.call('native_crashes')); say(all.length ? all.map((x) => `  ${String(x.id).padStart(3)}  ${x.verdict.padEnd(12)}  ${x.type}${x.at ? ` in ${x.at.fn} (${x.at.file}:${x.at.line})` : ''}${x.findingId ? `, finding ${x.findingId}` : x.rejected ? ', rejected' : ''}`).join('\n') : 'No crashes yet.'); return; }
    const x = need(await c.call('native_crashes', { id: int(id, 'The crash number'), withInput: !!v.save }));
    if (v.save) fs.writeFileSync(v.save, Buffer.from(x.base64, 'base64'));
    say(`Crash ${x.id}: ${x.why}\nProgram ${x.program} of build ${x.buildId}. Input: ${x.inputLength} bytes, SHA-256 ${x.inputSha256}${v.save ? `, saved as ${v.save}` : ''}\n\n${x.trace}`);
  },
  coverage: (args) => coverage(!!parse(args, { all: { type: 'boolean' } }).values.all),
  async findings(args) {
    const { positionals: [id] } = parse(args, {});
    if (id) { const f = need(await c.call('findings_get', { id: int(id, 'The finding number') })); say(`Finding ${f.id}: ${f.title}\n${f.status}. ${f.proof}\n`); for (const r of f.requests) say(`--- request ${r.id}${r.identity ? `, ${r.identity}` : ''}\n${r.request.trim()}\n\n${r.response.slice(0, 3000)}\n`); return; }
    const all = need<any[]>(await c.call('findings_list'));
    say(all.length ? all.map(findingLine).join('\n') : 'No findings yet.');
  },
  async report(args) {
    const { values: v } = parse(args, { out: { type: 'string' } });
    const md = need(await c.call('findings_report')).markdown as string;
    if (v.out) { fs.writeFileSync(v.out, md, 'utf8'); say(`Saved ${path.resolve(v.out)}`); } else say(md);
  },
  guide: ([part]) => say(part === 'ai' ? INSTRUCTIONS.split('\n').filter((l) => ONLY_AI.test(l)).join('\n') : GUIDE()),
  async tools([name]) {
    const all = await c.tools();
    if (!name) { for (const t of all) say(`${t.name}${t.annotations.readOnlyHint ? '' : ' *'}\n    ${t.description.split(/(?<=\.)\s/)[0]}`); say('\n* needs a reason. Parameters: tools <name>'); return; }
    const t = all.find((x) => x.name === name.replace(/\./g, '_'));
    if (!t) throw new UsageError(`There is no tool "${name}". Run tools for the list.`);
    say(`${t.name}\n${t.description}\n\n${JSON.stringify(t.inputSchema, null, 2)}`);
  },
  async call([name, ...rest]) {
    if (!name) throw new UsageError('call <tool> [name=value ...]');
    say(JSON.stringify(need(await c.call(name.replace(/\./g, '_'), await argsOf(rest))) ?? { done: true }, null, 2));
  },
  async run(args) {
    const { values: v, positionals: [target] } = parse(args, { help: { type: 'boolean' }, accounts: { type: 'string' }, provider: { type: 'string' }, model: { type: 'string' }, 'max-spend': { type: 'string', default: '2' }, 'max-requests': { type: 'string', default: '500' }, minutes: { type: 'string', default: '30' }, depth: { type: 'string', default: 'thorough' }, source: { type: 'string' }, out: { type: 'string' }, 'fail-on': { type: 'string', default: 'low' } });
    if (v.help || !target) { say(RUN_HELP); return v.help ? 0 : 2; }
    const accounts = v.accounts !== undefined ? await value(v.accounts) : process.env.DELICTI_ACCOUNTS;
    return run(home(), { target, provider: v.provider, model: v.model, accounts: accounts?.trim(), source: v.source, depth: v.depth, out: v.out, maxSpend: Number(v['max-spend']), maxRequests: Number(v['max-requests']), minutes: Number(v.minutes), failOn: v['fail-on'] }, say);
  },
  app: openApp,
  approve,
  async __daemon() { await startDaemon(home(), () => process.exit(0)); return -1; },
};

async function main(): Promise<number> {
  const [name, ...args] = process.argv.slice(2);
  if (['version', '--version', '-v'].includes(name)) { say(createRequire(import.meta.url)('../../package.json').version); return 0; }
  if (!name || ['help', '--help', '-h'].includes(name)) { say(HELP); return 0; }
  if (!Object.hasOwn(commands, name)) throw new UsageError(`There is no command "${name}". Run help for the list.`);
  if (name !== 'run' && args.includes('--help')) { say(HELP); return 0; }
  const code = await commands[name](args);
  return typeof code === 'number' ? code : 0;
}

process.stdout.on('error', (e: NodeJS.ErrnoException) => { if (e.code === 'EPIPE') process.exit(0); });
main().then((code) => { if (code >= 0) process.exitCode = code; }, (err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = err instanceof NeedsPerson ? 3 : err instanceof UsageError ? 2 : 1;
});
