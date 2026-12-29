import { execFile, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { Engine } from '../src/core/engine.js';
import { takeLock } from '../src/core/lock.js';
import { INSTRUCTIONS, listTools } from '../src/core/mcp.js';
import { startDaemon } from '../src/cli/daemon.js';
import { run } from '../src/cli/run.js';
import { Approvals, checkCiCode, ciCode, parseTarget } from '../src/cli/targets.js';
import { startLab, type Lab } from '../src/bench/lab.js';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-cli-'));
let n = 0;
const fresh = () => path.join(tmp, `home${++n}`);
let lab: Lab, target: string;
beforeAll(async () => {
  // The real command, as it is built for people.
  const b = spawnSync(process.execPath, ['node_modules/vite/bin/vite.js', 'build', '--config', 'cli.vite.config.ts', '--logLevel', 'warn', '--outDir', path.join(tmp, 'repo/out/cli')], { encoding: 'utf8' });
  expect(b.status, b.stderr).toBe(0);
  fs.mkdirSync(path.join(tmp, 'repo/bin'), { recursive: true });
  fs.copyFileSync('bin/delicti.mjs', path.join(tmp, 'repo/bin/delicti.mjs'));
  fs.writeFileSync(path.join(tmp, 'repo/package.json'), '{"type":"module"}');
  fs.symlinkSync(path.resolve('node_modules'), path.join(tmp, 'repo/node_modules'), 'junction');
  lab = await startLab(process.cwd());
  target = `http://127.0.0.1:${lab.ports.notes}`;
}, 60_000);
afterAll(() => { lab?.stop(); fs.unlinkSync(path.join(tmp, 'repo/node_modules')); });
afterEach(() => { vi.unstubAllEnvs(); vi.unstubAllGlobals(); });

/** Runs the command. `typed` stands in for a person at a terminal. */
const cli = (home: string, args: string[], input?: string, typed = false) => new Promise<{ code: number; out: string }>((resolve) => {
  const tty = 'data:text/javascript,process.stdin.isTTY=true;process.stdout.isTTY=true;';
  const p = execFile(process.execPath, [...(typed ? ['--import', tty] : []), path.join(tmp, 'repo/bin/delicti.mjs'), ...args], { env: { ...process.env, DELICTI_HOME: home, CI: '' }, timeout: 30_000 },
    (err, stdout, stderr) => resolve({ code: err ? Number((err as any).code ?? 99) : 0, out: stdout + stderr }));
  p.stdin!.end(input ?? '');
});

describe('which targets may be tested', () => {
  it('only this computer is free, however another address is dressed up', () => {
    for (const t of ['http://localhost:3000', 'localhost:3000', '127.0.0.1:80', 'http://127.1.2.3:1/x', 'http://LOCALHOST:3000', 'http://0x7f000001:3000']) expect([t, parseTarget(t).local]).toEqual([t, true]);
    for (const t of ['http://localhost.evil.com:80', 'http://127.0.0.1.evil.com:80', 'http://192.168.1.5:80', 'http://10.0.0.1:80', 'http://0.0.0.0:80', 'https://example.com', 'https://*.example.com', 'http://127.evil.com:1']) expect([t, parseTarget(t).local]).toEqual([t, false]);
    for (const t of ['', 'localhost', 'http://localhost/', 'http://a:b@localhost:1', 'ftp://localhost:1', '*', 'https://*', 'https://*.com', 'http://1*:80', 'http://[::1]:80']) expect(() => parseTarget(t), t).toThrow();
  });
  it('an approval is for one exact address and runs out', () => {
    const a = new Approvals(fresh());
    const t = parseTarget('https://staging.example.com');
    expect(() => a.check(t)).toThrow(/a person has to allow it/);
    a.add(t.url, 1);
    a.check(t);
    for (const other of ['http://staging.example.com', 'https://staging.example.com:8443', 'https://example.com', 'https://a.staging.example.com']) expect(() => a.check(parseTarget(other)), other).toThrow();
    vi.useFakeTimers({ now: Date.now() + 25 * 3_600_000 });
    try { expect(() => a.check(t)).toThrow(); } finally { vi.useRealTimers(); }
  });
  it('the approval for CI too, and it cannot be edited', () => {
    const t = parseTarget('https://staging.example.com');
    const code = ciCode(t.url, 30);
    checkCiCode(code, t);
    checkCiCode(undefined, parseTarget('localhost:3000'));
    expect(() => checkCiCode(undefined, t)).toThrow(/not set/);
    expect(() => checkCiCode(code, parseTarget('https://example.com'))).toThrow(/is for/);
    expect(() => checkCiCode(code, t, Date.now() + 31 * 86_400_000)).toThrow(/ran out/);
    const forged = Buffer.from(JSON.stringify({ url: 'https://example.com', until: Date.now() * 2 })).toString('base64url');
    expect(() => checkCiCode(code.replace(/\.[^.]+\./, `.${forged}.`), parseTarget('https://example.com'))).toThrow(/not a valid/);
  });
});

describe('the instructions agents get', () => {
  // A stray backtick once ended the text a third of the way in, and TypeScript read the rest as a type.
  it('are whole, and name only tools that exist', async () => {
    const text = INSTRUCTIONS as string;
    for (const part of ['Signing in:', 'Reflected input:', 'AI features:', 'Hidden endpoints:', 'Only proof creates', 'Coverage: leads_coverage']) expect(text).toContain(part);
    expect(text.endsWith('it was seen with.')).toBe(true);
    const e = new Engine(path.join(tmp, 'tools.db'));
    const tools = new Set(listTools(e).map((t) => t.name));
    e.close();
    const named = [...new Set([...text.matchAll(/\b(?:access|bulk|callbacks|decoder|findings|leads|sender|source|task|traffic|websocket)_[a-zA-Z]+/g)].map((m) => m[0]))];
    expect(named.filter((t) => !tools.has(t))).toEqual([]);
  });
});

describe('the background process', () => {
  const post = async (home: string, where: string, body: unknown, token?: string) => {
    const d = JSON.parse(fs.readFileSync(path.join(home, 'daemon.json'), 'utf8'));
    const r = await fetch(`http://127.0.0.1:${d.port}${where}`, { method: 'POST', headers: { authorization: `Bearer ${token ?? d.token}` }, body: JSON.stringify(body) });
    return { status: r.status, ...(r.status === 200 ? await r.json() as any : {}) };
  };
  it('decides for itself what may be tested, whatever the command sends', async () => {
    const home = fresh();
    const d = await startDaemon(home, () => {});
    try {
      expect((await post(home, '/control', { op: 'info' }, 'dlc_wrong')).status).toBe(401);
      expect((await post(home, '/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' })).error.message).toMatch(/No test is open/);
      expect(await post(home, '/control', { op: 'open', params: { target: 'https://example.com' } })).toMatchObject({ needsPerson: true });
      expect(await post(home, '/control', { op: 'addScope', params: { target: 'localhost:1' } })).toMatchObject({ error: expect.stringMatching(/No test is open/) });
      expect((await post(home, '/control', { op: 'constructor' })).error).toMatch(/Unknown operation/);
      expect((await post(home, '/control', { op: 'open', params: { target } })).result.scope).toEqual([target.slice(7)]);
      expect(await post(home, '/control', { op: 'addScope', params: { target: 'https://example.com' } })).toMatchObject({ needsPerson: true });
      // Even with its own port in scope, Delicti does not send requests to itself.
      await post(home, '/control', { op: 'addScope', params: { target: `localhost:${d.port}` } });
      const self = await post(home, '/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'sender_request', arguments: { reason: 'x', target: { scheme: 'http', host: 'localhost', port: d.port }, raw: 'GET / HTTP/1.1\r\nHost: x\r\n\r\n' } } });
      expect(self.result.content[0].text).toMatch(/Delicti's own port/);
      // Agents still cannot use the tester's own actions.
      const scope = await post(home, '/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'scope_set', arguments: { reason: 'x', include: [{ host: '*' }] } } });
      expect(JSON.parse(scope.result.content[0].text).status).toBe('blocked');
    } finally { await d.stop(); }
  });
  it('an earlier project is reopened only while its target is still allowed', async () => {
    const home = fresh();
    new Approvals(home).add('https://staging.example.com', 1);
    let d = await startDaemon(home, () => {});
    expect((await post(home, '/control', { op: 'open', params: { target: 'https://staging.example.com' } })).result.active).toBe(true);
    await d.stop();
    fs.rmSync(path.join(home, 'approved.json'));
    d = await startDaemon(home, () => {});
    try {
      expect(await post(home, '/control', { op: 'open', params: {} })).toMatchObject({ needsPerson: true });
      expect((await post(home, '/control', { op: 'info' })).result.active).toBe(false);
    } finally { await d.stop(); }
  });
  it('one data folder is used by one Delicti, and closes itself when nobody uses it', async () => {
    const home = fresh();
    let ended = 0;
    const d = await startDaemon(home, () => { ended++; }, 200);
    expect(takeLock(home)).toBeNull();
    await expect(startDaemon(home, () => {})).rejects.toThrow(/already open/);
    await vi.waitFor(() => expect(ended).toBe(1), { timeout: 5000 });
    const release = takeLock(home);
    expect(release).not.toBeNull();
    release!();
    await d.stop();
  });
});

describe('the command', () => {
  it('goes from nothing to a proved finding and a report', async () => {
    const home = fresh();
    expect(await cli(home, ['status'])).toMatchObject({ code: 0, out: expect.stringMatching(/No test is open/) });
    // Two at the same moment: one process, no error.
    const both = await Promise.all([cli(home, ['start', target]), cli(home, ['start', target])]);
    expect(both.map((b) => [b.code, b.out.includes('Testing 127.0.0.1')])).toEqual([[0, true], [0, true]]);
    const secret = path.join(tmp, 'login.json');
    fs.writeFileSync(secret, '{"user":"alice","password":"alice-pass-1"}');
    expect((await cli(home, ['send', 'POST', '/login', '--json', `@${secret}`])).out).toMatch(/^request 1: 302/);
    expect((await cli(home, ['send', 'POST', '/login', '--json', '-'], '{"user":"bob","password":"bob-pass-2"}')).out).toMatch(/^request 2: 302/);
    await cli(home, ['user', 'alice', '--from', '1', '--marker', 'alice@notes.test']);
    await cli(home, ['user', 'bob', '--from', '2', '--marker', 'bob@notes.test']);
    const read = (await cli(home, ['send', 'GET', `${target}/api/notes/101`, '--as', 'alice'])).out;
    expect(read).toMatch(/Bank details/);
    expect(read).toMatch(/more headers: --full/);
    expect(read).not.toMatch(/^date:/im);
    const test = await cli(home, ['access-test', '3', '--owner', 'alice', '--other', 'bob']);
    expect(test.out).toMatch(/CONFIRMED {2}GET[^]*Finding 1[^]*Run coverage/);
    expect((await cli(home, ['coverage'])).out).toMatch(/\/api\/notes\/\{id\}\s+FINDING/);
    const held = await cli(home, ['send', 'DELETE', '/api/notes/101', '--as', 'bob']);
    expect(held).toMatchObject({ code: 1, out: expect.stringMatching(/approve change-others/) });
    const file = path.join(tmp, 'report.md');
    await cli(home, ['report', '--out', file]);
    expect(fs.readFileSync(file, 'utf8')).toMatch(/Broken access control[^]*What was checked/);
    expect((await cli(home, ['call', 'leads_add', 'title=From pairs', 'endpoint=/a/{id}', 'reason=x'])).out).toMatch(/"title": "From pairs"/);
    // Stopping and starting straight after goes on with the same project.
    expect((await cli(home, ['stop'])).out).toMatch(/Stopped/);
    expect((await cli(home, ['start'])).out).toMatch(/confirmed .*Broken access control/);
    await cli(home, ['stop']);
  }, 60_000);
  it('asks a person for what is theirs, with exit code 3', async () => {
    const home = fresh();
    const site = 'https://staging.example.com';
    expect(await cli(home, ['start', site])).toMatchObject({ code: 3, out: expect.stringMatching(/approve https:\/\/staging\.example\.com/) });
    expect(fs.existsSync(path.join(home, 'daemon.json'))).toBe(false);
    expect((await cli(home, ['approve', site], 'staging.example.com\n')).code).toBe(3);
    expect((await cli(home, ['approve', site], 'yes\n', true)).code).toBe(1);
    expect((await cli(home, ['start', site])).code).toBe(3);
    expect(await cli(home, ['approve', site], 'staging.example.com\n', true)).toMatchObject({ code: 0, out: expect.stringMatching(/may be tested for 1 day/) });
    expect((await cli(home, ['start', site])).code).toBe(0);
    expect((await cli(home, ['approve', 'requests', '900'], '900\n')).code).toBe(3);
    expect((await cli(home, ['approve', 'requests', '900'], '900\n', true)).code).toBe(0);
    expect((await cli(home, ['status'])).out).toMatch(/0 of 900/);
    expect((await cli(home, ['send', 'GET', 'https://other.example.org/'])).code).toBe(3);
    await cli(home, ['stop']);
  }, 60_000);
  it('explains wrong use with exit code 2', async () => {
    const home = fresh();
    const url = 'http://localhost:1/';
    const wrong = [['nope'], ['constructor'], ['start', 'localhost'], ['send', 'GET'], ['send', 'GET', url, '--json', '{bad'], ['send', 'GET', url, '-H', 'bad'], ['access-test', '1'], ['send', 'GET', url, '--what'], ['run', target, '--fail-on', 'x']];
    const codes = await Promise.all(wrong.map(async (args) => [args.join(' '), (await cli(home, args)).code]));
    expect(codes).toEqual(wrong.map((args) => [args.join(' '), 2]));
    expect((await cli(home, ['send', 'GET', '/'])).out).toMatch(/not running/);
    const guide = (await cli(home, ['guide'])).out;
    expect(guide).toMatch(/exit code 3/);
    expect(guide).not.toContain('- AI features:');
    expect((await cli(home, ['guide', 'ai'])).out).toMatch(/^- WebSockets:[\s\S]*- AI features:/);
  }, 60_000);
});

describe('run, for CI', () => {
  const steps = (calls: [string, object][]) => {
    let i = 0;
    const real = fetch;
    vi.stubGlobal('fetch', async (u: any, init: any) => {
      if (!String(u).includes('openrouter.ai')) return real(u, init);
      const next = calls[i++];
      return new Response(JSON.stringify({ usage: { cost: 0.01 }, choices: [next ? { message: { content: '', tool_calls: [{ id: `c${i}`, type: 'function', function: { name: next[0], arguments: JSON.stringify({ reason: 'x', ...next[1] }) } }] }, finish_reason: 'tool_calls' } : { message: { content: 'Done.' }, finish_reason: 'stop' }] }));
    });
  };
  const opts = (o = {}) => ({ target, provider: 'openrouter', model: 'test', depth: 'quick', maxSpend: 1, maxRequests: 50, minutes: 1, failOn: 'low', out: path.join(tmp, `run${++n}.md`), ...o });
  const req = (line: string, json?: object, as?: string): [string, object] => ['sender_request', { as, target: { scheme: 'http', host: '127.0.0.1', port: Number(target.split(':')[2]) }, raw: `${line} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n${json ? 'Content-Type: application/json\r\n' : ''}\r\n${json ? JSON.stringify(json) : ''}` }];
  it('fails the build on a finding, unless it is below the level asked for', async () => {
    vi.stubEnv('OPENROUTER_API_KEY', 'test'); vi.stubEnv('CI', 'true');
    const found: [string, object][] = [req('POST /login', { user: 'alice', password: 'alice-pass-1' }), req('POST /login', { user: 'bob', password: 'bob-pass-2' }),
      ['access_adoptSession', { name: 'alice', requestId: 1, markers: ['alice@notes.test'] }], ['access_adoptSession', { name: 'bob', requestId: 2, markers: ['bob@notes.test'] }],
      req('GET /api/notes/101', undefined, 'alice'), ['access_run', { owner: 'alice', other: 'bob', requestIds: [3] }]];
    const said: string[] = [];
    const o = opts();
    steps(found);
    expect(await run(fresh(), o, (s) => said.push(s))).toBe(4);
    expect(said.join('\n')).toMatch(/1 confirmed finding:\n? *[^]*high/);
    expect(fs.readFileSync(o.out, 'utf8')).toMatch(/Broken access control/);
    steps(found);
    expect(await run(fresh(), opts({ failOn: 'critical' }), () => {})).toBe(0);
  });
  it('never passes when nothing was tested or the run was cut short', async () => {
    vi.stubEnv('OPENROUTER_API_KEY', 'test'); vi.stubEnv('CI', '');
    const said: string[] = [];
    steps([]);
    expect(await run(fresh(), opts(), (s) => said.push(s))).toBe(1);
    expect(said.join('\n')).toMatch(/DID NOT FINISH/);
    steps([req('GET /'), req('GET /login')]);
    expect(await run(fresh(), opts({ maxRequests: 1 }), () => {})).toBe(1);
    steps([req('GET /')]);
    expect(await run(fresh(), opts(), () => {})).toBe(0);
  });
  it('needs the key, and an approval for anything not on this computer', async () => {
    vi.stubEnv('OPENROUTER_API_KEY', ''); vi.stubEnv('CI', 'true'); vi.stubEnv('DELICTI_APPROVAL', '');
    await expect(run(fresh(), opts(), () => {})).rejects.toThrow(/OPENROUTER_API_KEY/);
    await expect(run(fresh(), opts({ target: 'https://example.com' }), () => {})).rejects.toThrow(/DELICTI_APPROVAL/);
  });
});

describe('researching code from the terminal', () => {
  it('keeps areas, rounds and dead ends, and picks them up after a restart', async () => {
    const home = fresh(), lib = path.resolve('scripts/practice-lib');
    const ok = async (...a: string[]) => { const r = await cli(home, a); expect([a[0], r.code, r.out]).toEqual([a[0], 0, r.out]); return r.out; };
    expect(await ok('start', '--source', lib)).toContain('guide code');
    expect(await ok('guide', 'code')).toContain('cheapest test');
    expect(await ok('guide', 'code', 'more')).toContain('research_end');
    fs.writeFileSync(path.join(home, 'ideas.txt'), '# read\n- Name length | src/tinymsg.c:13 | a name of 300 bytes | twice\n2. Note length\n');
    expect(await ok('suspect', `@${path.join(home, 'ideas.txt')}`)).toContain('Written down: 1 to 2. 2 suspicions to test.');
    expect(await ok('suspects')).toMatch(/1  Name length  \[src\/tinymsg.c:13\]\n\s+test: a name of 300 bytes \| twice\n\s+2  Note length/);
    expect((await cli(home, ['settle', '1', 'x'])).code).toBe(2);
    expect(await ok('settle', '1,2', 'Checked before the copy', '--no')).toContain('0 suspicions to test');
    expect(await ok('via')).toMatch(/http:\/\/delicti:\w+@127\.0\.0\.1:\d+/);
    expect(await ok('area', 'Names', '--at', 'src/tinymsg.c:read_name', '--priority', 'high')).toContain('Area 1');
    await ok('dig', '1', 'Is the length checked?');
    expect((await cli(home, ['end', '1', '--learned', 'x'])).code).toBe(2);
    expect(await ok('end', '1', '--learned', 'It is not', '--untried', 'Nothing ran', '--read', 'src/tinymsg.c:8-14', '--close')).toContain('it was read, but nothing was run');
    expect(await ok('branch', '1', 'Notes', '--at', 'src/tinymsg.c:read_note')).toContain('Area 2');
    await ok('stop');
    expect(await ok('start', '--source', lib)).toContain('1 code area not started');
    expect(await ok('dig', '1', 'Once more')).toMatch(/Round 2[^]*learned: It is not\n +not tried: Nothing ran/);
    expect(await ok('research')).toMatch(/#1 {2}Names {2}\[working, high priority\][^]*round 2: Once more[^]*\n {2}#2 {2}Notes/);
    expect(await ok('research', '1')).toMatch(/Round 1, closed the area[^]*Read: src\/tinymsg.c:8-14[^]*Round 2, open/);
    await ok('stop');
  }, 60_000);
});
