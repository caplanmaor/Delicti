import http from 'node:http';
import { execFileSync } from 'node:child_process';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { callTool, Engine, TESTER } from '../src/core/index.js';
import { boxAt, telling, tryOf } from '../src/core/appBox.js';
import { ScriptDoor } from '../src/core/scriptDoor.js';
import { changingCommand, endpointOf, normalizeEndpoint } from '../src/core/leads.js';
import { movesOf } from '../src/core/steer.js';

let e: Engine, server: http.Server, port: number, door: ScriptDoor, open = true, seen: { url: string; headers: http.IncomingHttpHeaders; body: Buffer }[];
const SESSION = 'sess-0123456789abcdef-secret';
const call = (name: string, args: Record<string, unknown> = {}) => callTool(e, 'script', name, { ...(/list|next/.test(name) ? {} : { reason: 'test' }), ...args }) as Promise<any>;
/** What Python or curl does with a proxy. */
const through = (url: string, o: { method?: string; headers?: http.OutgoingHttpHeaders; body?: string | Buffer; key?: string } = {}) => new Promise<{ status: number; headers: http.IncomingHttpHeaders; body: Buffer }>((resolve, reject) => {
  const u = new URL(door.url), auth = o.key ?? `Basic ${Buffer.from(`${u.username}:${u.password}`).toString('base64')}`;
  const q = http.request({ host: '127.0.0.1', port: door.port!, path: url, method: o.method ?? 'GET', headers: { host: new URL(url).host, 'proxy-authorization': auth, ...o.headers } }, (r) => { const b: Buffer[] = []; r.on('data', (d) => b.push(d)).on('end', () => resolve({ status: r.statusCode!, headers: r.headers, body: Buffer.concat(b) })); });
  q.on('error', reject); q.end(o.body);
});
const at = (p: string) => `http://127.0.0.1:${port}${p}`;

beforeEach(async () => {
  seen = []; open = true;
  server = http.createServer((q, s) => { const b: Buffer[] = []; q.on('data', (d) => b.push(d)).on('end', () => {
    seen.push({ url: q.url!, headers: q.headers, body: Buffer.concat(b) });
    if (q.url === '/login') { s.setHeader('set-cookie', `sid=${SESSION}; Path=/`); s.end('in'); return; }
    if (q.url === '/picture') { s.setHeader('content-type', 'image/png'); s.end(Buffer.from([0, 255, 1, 254])); return; }
    if (q.url === '/mixed') { s.setHeader('content-type', 'image/png'); s.end(Buffer.concat([Buffer.from([0, 255]), Buffer.from(SESSION)])); return; }
    if (q.url === '/drop') { q.socket.destroy(); return; }
    s.setHeader('content-type', 'text/plain'); s.end(`you sent ${q.headers.cookie ?? 'nothing'}`);
  }); });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  port = (server.address() as AddressInfo).port;
  e = new Engine(':memory:');
  await e.dispatch(TESTER, 'scope.set', { include: [{ host: '127.0.0.1', port }], exclude: [] });
  await e.dispatch(TESTER, 'task.setLimits', { maxRequests: 20, maxRatePerSec: 100, maxSpendUsd: 1 });
  door = new ScriptDoor(e, 'script', () => open);
  await door.start();
  e.ownPorts.add(door.port!);
});
afterEach(async () => { await door.stop(); e.close(); server.close(); });

describe('scripts that send through Delicti', () => {
  it('are recorded, and hold a session without seeing it', async () => {
    const login = await through(at('/login')), cookie = String(login.headers['set-cookie']).split(';')[0];
    expect(cookie).toMatch(/^sid=\{\{secret:/);
    const r = await through(at('/me?a=1'), { headers: { cookie } });
    // The target got the real one, and what it says about it is hidden again.
    expect(seen[1].headers.cookie).toBe(`sid=${SESSION}`);
    expect(r.body.toString()).toBe(`you sent ${cookie}`);
    expect(e.store.getRequest(Number(r.headers['x-delicti-request']))).toMatchObject({ path: '/me?a=1', author: 'agent:script', status: 200 });
    expect(Object.keys(seen[1].headers).filter((h) => /delicti|proxy/.test(h))).toEqual([]);
    expect(e.store.listTabs()).toEqual([]);
  });
  it('may put a hidden secret into an address, where programs encode it', async () => {
    const login = await through(at('/login')), hidden = /\{\{secret:\w+\}\}/.exec(String(login.headers['set-cookie']))![0];
    await through(at(`/join/${encodeURIComponent(hidden)}?t=${encodeURIComponent(hidden).replace('%3A', ':')}`));
    expect(seen[1].url).toBe(`/join/${SESSION}?t=${SESSION}`);
    expect(e.redactor.redactText('Cookie: remember=true; a=b')).toContain('remember=true');
  });
  it('send as a test user, for a lead, with any body', async () => {
    const login = await through(at('/login'));
    await call('access_adoptSession', { name: 'bob', requestId: Number(login.headers['x-delicti-request']) });
    const lead = (await call('leads_add', { title: 'x', endpoint: '/me' })).result.id, body = Buffer.from([0, 1, 2, 255, 13, 10, 0]);
    const r = await through(at('/me'), { method: 'POST', body, headers: { 'x-delicti-as': 'bob', 'x-delicti-lead': String(lead), 'content-type': 'application/octet-stream' } });
    expect(seen[1].headers.cookie).toBe(`sid=${SESSION}`);
    expect(seen[1].body.equals(body)).toBe(true);
    expect(e.store.getRequest(Number(r.headers['x-delicti-request']))).toMatchObject({ identity: 'bob', leadId: lead });
    expect((await through(at('/me'), { headers: { 'x-delicti-as': 'nobody' } })).headers['x-delicti']).toBe('blocked');
  });
  it('stay inside scope, limits and take over', async () => {
    const blocked = async (url: string, why: RegExp, o = {}) => { const n = seen.length, r = await through(url, o); expect(r.headers['x-delicti']).toBe('blocked'); expect(r.body.toString()).toMatch(why); expect(seen).toHaveLength(n); return r.status; };
    expect(await blocked('http://example.com/', /Out of scope/)).toBe(403);
    await blocked(`http://127.0.0.1:${door.port}/`, /Out of scope|own port/);
    expect(await blocked(at('/'), /whole address/, { key: 'Basic eDp5' })).toBe(407);
    open = false; expect(await blocked(at('/'), /no test is open/)).toBe(503); open = true;
    await e.dispatch(TESTER, 'task.setLimits', { maxRequests: 1, maxRatePerSec: 100, maxSpendUsd: 1 });
    expect((await through(at('/'))).status).toBe(200);
    await blocked(at('/'), /Request limit/);
  });
  it('get data as it is, but no secret inside it', async () => {
    await through(at('/login'));
    expect([...(await through(at('/picture'))).body]).toEqual([0, 255, 1, 254]);
    expect((await through(at('/mixed'))).body.toString('latin1')).not.toContain(SESSION);
    const gone = await through(at('/drop'));
    expect([gone.status, gone.headers['x-delicti']]).toEqual([504, 'no-answer']);
  });
});

describe('apps with one address for everything', () => {
  it('have an endpoint for each command, and no other query makes one', () => {
    expect(endpointOf('/json.htm?type=command&param=getusers&idx=4')).toBe('/json.htm?param=getusers');
    expect(normalizeEndpoint('http://x:1/json.htm?param=getusers')).toBe('/json.htm?param=getusers');
    for (const q of ['?q=getusers', '?action=17', '?param=../x', '?']) expect(endpointOf(`/a/7${q}`)).toBe('/a/{id}');
  });
  it('do not run a command that changes something several times to compare it', async () => {
    for (const c of ['addscene', 'deleteuser', 'setused', 'switchlight', 'clearlog', 'resetsecuritystatus']) expect(changingCommand(`/json.htm?param=${c}`)).toBe(c);
    for (const c of ['getusers', 'settings', 'switches', 'address', 'devices_list']) expect(changingCommand(`/json.htm?param=${c}`)).toBeNull();
    const login = await through(at('/login'));
    await call('access_adoptSession', { name: 'bob', requestId: Number(login.headers['x-delicti-request']) });
    const r = await through(at('/json.htm?param=addscene&name=x')), sent = seen.length;
    expect((await call('access_compare', { requestIds: [Number(r.headers['x-delicti-request'])] })).message).toMatch(/addscene, which changes something/);
    expect(seen).toHaveLength(sent);
  });
  it('are not called untouched after a request without a lead', async () => {
    await through(at('/json.htm?param=getusers'));
    expect(movesOf(e).map((m) => m.what).join()).not.toContain('getusers');
  });
  it('keep the conversation of a protocol inside the app when a request is sent as a user', async () => {
    const login = await through(at('/login'));
    await call('access_adoptSession', { name: 'bob', requestId: Number(login.headers['x-delicti-request']) });
    await through(at('/mcp'), { headers: { 'x-delicti-as': 'bob', 'mcp-session-id': 'conversation-123456', 'x-auth-token': 'somebody-elses-token' } });
    expect(seen[1].headers['mcp-session-id']).toBe('conversation-123456');
    expect(seen[1].headers['x-auth-token']).toBeUndefined();
    expect(seen[1].headers.cookie).toBe(`sid=${SESSION}`);
  });
});

describe('suspicions', () => {
  it('are written down at once, come first in what to do, and are left work until settled', async () => {
    const ideas = [{ text: 'Notes of others', where: 'a.js:4', test: 'read note 1 as bob' }, { text: 'Slow pattern' }];
    expect((await call('ideas_add', { ideas })).result).toEqual({ ids: [1, 2], open: 2 });
    expect((await call('ideas_add', { ideas })).result).toEqual({ ids: [], open: 2 });
    expect(movesOf(e)[0]).toMatchObject({ what: expect.stringContaining('Notes of others'), why: expect.stringContaining('2 not tested') });
    expect((await call('leads_coverage')).result.left[0]).toBe('2 suspicions not tested');
    // For a running app, a word is not enough.
    expect((await call('ideas_settle', { ids: [1], shown: true, note: 'bob reads it' })).status).toBe('blocked');
    const id = Number((await through(at('/notes/1'))).headers['x-delicti-request']);
    const { leadId } = (await call('ideas_settle', { ids: [1], shown: true, note: 'bob reads it', requestIds: [id] })).result;
    expect(e.store.getLead(leadId)).toMatchObject({ title: 'Notes of others', claim: 'bob reads it', endpoint: '/notes/{id}' });
    expect(e.store.getRequest(id)).toMatchObject({ leadId });
    // Saying it is shown never makes a finding.
    expect(e.store.listFindings()).toEqual([]);
    await call('ideas_settle', { ids: [2], shown: false, note: 'takes 3 ms at any length' });
    expect((await call('ideas_list')).result.ideas).toEqual([]);
    const md = (await call('findings_report')).result.markdown;
    expect(md).toMatch(/Not confirmed[\s\S]*Notes of others[\s\S]*Tested, and not so:[\s\S]*Slow pattern: takes 3 ms/);
    await call('ideas_add', { ideas: [{ text: 'Mail flood' }] });
    await call('ideas_settle', { ids: [3], untested: true, note: 'no mail server here' });
    expect((await call('findings_report')).result.markdown).toMatch(/Not tested:\s+- Mail flood: no mail server here/);
    expect((await call('ideas_settle', { ids: [9], shown: false, note: 'nothing' })).status).toBe('error');
  });
});

describe('an app that falls over', () => {
  it('is known by its container only, and tries are told apart by what matters', async () => {
    await expect(boxAt('x; rm', 1)).rejects.toThrow(/not the name/);
    expect(tryOf('GET', '/json.htm?type=command&param=udevice&svalue=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')).toBe('GET /json.htm?type=command&param=udevice&svalue');
    expect(telling('one\nError: Fatal signal 11\ntwo')).toEqual(['Error: Fatal signal 11']);
  });
  /** Needs Docker: DELICTI_DOCKER=1 */
  it.skipIf(!process.env.DELICTI_DOCKER)('is started again, and the request is kept with the end of the log', async () => {
    const name = `delicti-test-${process.pid}`, free = await new Promise<number>((r) => { const s = http.createServer().listen(0, '127.0.0.1', () => { const p = (s.address() as AddressInfo).port; s.close(() => r(p)); }); });
    const code = 'import http.server,os,signal\nclass H(http.server.BaseHTTPRequestHandler):\n stuck=0\n def do_POST(s): s.do_GET()\n def do_GET(s):\n  if s.path=="/late": __import__("threading").Timer(1,lambda:os._exit(139)).start()\n  while "loop" in s.path or H.stuck: H.stuck=1; __import__("time").sleep(1)\n  if "die" in s.path: print("Fatal signal 11",flush=True); os._exit(139)\n  s.send_response(200); s.end_headers(); s.wfile.write(b"ok")\nhttp.server.ThreadingHTTPServer(("",80),H).serve_forever()';
    execFileSync('docker', ['run', '-d', '--name', name, '-p', `127.0.0.1:${free}:80`, 'delicti-native:2', 'python3', '-c', code]);
    try {
      await expect(boxAt(name, 1)).rejects.toThrow(/does not serve port 1/);
      e.store.kvSet('appBox', await boxAt(name, free));
      await e.dispatch(TESTER, 'scope.set', { include: [{ host: '127.0.0.1', port: free }], exclude: [] });
      const url = (p: string) => `http://127.0.0.1:${free}${p}`;
      for (let i = 0; i < 40; i++) { try { await fetch(url('/')); break; } catch { await new Promise((r) => setTimeout(r, 250)); } }
      expect((await through(url('/'))).status).toBe(200);
      const down = await through(url('/die?x=1'));
      expect(down.headers['x-delicti']).toBe('app-stopped');
      expect(down.body.toString()).toMatch(/exit code 139[\s\S]*started again and answers[\s\S]*Fatal signal 11/);
      expect((await through(url('/'))).status).toBe(200);
      expect((await through(url('/die?x=1'))).body.toString()).toMatch(/2 times now/);
      expect(e.store.listFindings()).toMatchObject([{ kind: 'stopped', status: 'needs_review', evidence: { times: 2, exitCode: 139 } }]);
      // Work left behind by an upload is not blamed on whoever asks next.
      expect((await through(url('/late'), { method: 'POST' })).status).toBe(200);
      await new Promise((r) => setTimeout(r, 1500));
      expect((await through(url('/'))).body.toString()).toMatch(/POST \/late\) came just before/);
      expect(e.store.listFindings().map((f) => f.title)).toContain('The app stops: soon after POST /late');
      // An app that hangs is as good as down.
      const hung = await through(url('/loop'), { headers: { 'x-delicti-timeout': '2' } });
      expect(hung.body.toString()).toMatch(/answered nothing any more\). It was started again and answers/);
      expect(e.store.listFindings().map((f) => f.title)).toContain('The app hangs: GET /loop');
      expect((await through(url('/'))).status).toBe(200);
      // Stopped by hand, it stays stopped.
      execFileSync('docker', ['stop', '-t', '1', name]);
      expect((await through(url('/'))).headers['x-delicti']).not.toBe('app-stopped');
    } finally { execFileSync('docker', ['rm', '-f', name]); }
  }, 120_000);
});
