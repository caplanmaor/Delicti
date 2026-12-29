import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { Engine, TESTER, type Actor } from '../src/core/index.js';
import { compactHistory, FROM_DELICTI, memoryOf, type HistoryMessage } from '../src/core/memory.js';
import { signInOf, signInResult, SignInGuard } from '../src/core/signInGuard.js';
import { rateLimitWait } from '../src/core/rawSender.js';
import { judge } from '../src/core/accessTester.js';
import { parseRequest } from '../src/core/httpText.js';

const { BuiltInAgent } = await import('../src/main/agent.js');

const AGENT: Actor = { kind: 'agent', name: 'bot' };
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-long-'));
let engine: Engine, port = 0, n = 0;
let logins: string[] = [], busy = 0, hits = 0, inFlight = 0, most = 0;
const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    const send = (code: number, text: string, h: Record<string, string> = {}) => { res.writeHead(code, { 'content-type': 'text/plain', ...h }); res.end(text); };
    if (req.url === '/login') {
      logins.push(body); most = Math.max(most, ++inFlight);
      return void setTimeout(() => { inFlight--; const ok = body.includes('right'); send(ok ? 302 : 401, '', ok ? { location: '/', 'set-cookie': 'sid=abc' } : {}); }, 20);
    }
    if (req.url === '/busy') { hits++; return busy-- > 0 ? send(429, 'slow down', { 'retry-after': '1' }) : send(200, 'data of olive-marker'); }
    if (req.url === '/register') return send(204, '');
    send(200, 'home');
  });
});
const target = () => ({ scheme: 'http' as const, host: '127.0.0.1', port });
const request = (actor: Actor, line: string, body = '') => engine.dispatch(actor, 'sender.request', { target: target(), raw: `${line} HTTP/1.1\nHost: 127.0.0.1:${port}\n${body ? 'Content-Type: application/x-www-form-urlencoded\n' : ''}Connection: close\n\n${body}` }, { reason: 'test' });
const login = (user: string, password: string, actor: Actor = AGENT) => request(actor, 'POST /login', `user=${user}&password=${password}`);

beforeAll(async () => { await new Promise<void>((r) => server.listen(0, '127.0.0.1', r)); port = (server.address() as { port: number }).port; });
afterAll(async () => { server.closeAllConnections(); await new Promise((r) => server.close(r)); });
beforeEach(async () => {
  logins = []; busy = 0; hits = 0; most = 0;
  engine = new Engine(path.join(tmp, `p${++n}.db`));
  await engine.dispatch(TESTER, 'scope.set', { include: [{ host: '127.0.0.1', port }], exclude: [] });
  await engine.dispatch(TESTER, 'task.setLimits', { maxRequests: 500, maxRatePerSec: 100, maxSpendUsd: 1 });
});
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); engine.close(); });

/** Every result must follow the call it answers, with no call left open. */
function wellFormed(h: HistoryMessage[]) {
  let open: string[] = [];
  for (const m of h) {
    if (m.role === 'tool') { expect(open).toContain(m.tool_call_id); open = open.filter((x) => x !== m.tool_call_id); continue; }
    expect(open).toEqual([]);
    open = ((m.tool_calls as { id: string }[]) ?? []).map((c) => c.id);
  }
  expect(open).toEqual([]);
}

describe('long conversations', () => {
  const steps = (count: number, size = 10): HistoryMessage[] => Array.from({ length: count }, (_, i) => [
    { role: 'assistant', content: '', tool_calls: [{ id: `a${i}` }, { id: `b${i}` }] },
    { role: 'tool', tool_call_id: `a${i}`, content: 'x'.repeat(size) }, { role: 'tool', tool_call_id: `b${i}`, content: 'y' },
  ]).flat();
  it('leaves a short one alone', () => {
    const h = [{ role: 'user', content: 'goal' }, ...steps(5)];
    expect(compactHistory(h, () => 'M')).toBe(h);
  });
  it('keeps the goal, a summary and the latest steps, over and over', () => {
    let h: HistoryMessage[] = [{ role: 'user', content: 'goal: alice / pass' }];
    for (let round = 0; round < 6; round++) {
      h = compactHistory([...h, ...steps(30)], () => `memory ${round}`);
      wellFormed(h);
      expect(h[0].content).toBe('goal: alice / pass');
      expect(h.filter((m) => String(m.content).startsWith(FROM_DELICTI))).toHaveLength(1);
      expect(h[1].content).toContain(`memory ${round}`);
      expect(h.length).toBeLessThan(50);
    }
  });
  it('trims by size too, and always keeps the latest step', () => {
    const h = compactHistory([{ role: 'user', content: 'goal' }, ...steps(20, 30_000)], () => 'M');
    wellFormed(h);
    expect(JSON.stringify(h).length).toBeLessThan(260_000);
    const huge = compactHistory([{ role: 'user', content: 'goal' }, ...steps(2, 500_000)], () => 'M');
    wellFormed(huge);
    expect(huge.at(-1)!.tool_call_id).toBe('b1');
  });
  it('the summary comes from the project records', async () => {
    const add = async (title: string, endpoint: string) => ((await engine.dispatch(AGENT, 'leads.add', { title, endpoint }, { reason: 'r' })).result as { id: number }).id;
    await add('Try the export', '/api/export');
    const dead = await add('Guess ids', '/api/orders/{id}');
    await engine.dispatch(AGENT, 'leads.stop', { id: dead, why: 'owner is checked' }, { reason: 'r' });
    const text = memoryOf(engine);
    expect(text).toMatch(/not tested yet:\n- lead \d+ on \/api\/export: Try the export/);
    expect(text).toMatch(/given up:\n- lead \d+ .*owner is checked/);
  });
});

describe('built-in agent on OpenRouter', () => {
  const run = async (reply: (step: number) => object, finish = 'stop') => {
    vi.stubEnv('OPENROUTER_API_KEY', 'test');
    const sent: HistoryMessage[][] = [];
    vi.stubGlobal('fetch', async (_url: string, init: { body: string }) => {
      sent.push(JSON.parse(init.body).messages);
      const message = reply(sent.length) as { tool_calls?: unknown };
      return new Response(JSON.stringify({ choices: [{ message, finish_reason: message.tool_calls ? 'tool_calls' : finish }] }));
    });
    const agent = new BuiltInAgent(engine, fs.mkdtempSync(path.join(tmp, 'agent-')));
    await agent.say('Test the shop as alice');
    return { sent, agent };
  };
  const call = (i: number) => ({ content: '', tool_calls: [{ id: `c${i}`, type: 'function', function: { name: 'task_get', arguments: '{}' } }] });
  it('still knows the goal and its latest steps after 100 steps', async () => {
    const { sent } = await run((i) => (i <= 100 ? call(i) : { content: 'done' }));
    expect(sent).toHaveLength(101);
    for (const m of sent) { expect(m[1].content).toBe('Test the shop as alice'); wellFormed(m.slice(1)); }
    expect(sent.at(-1)!.at(-1)!.tool_call_id).toBe('c100');
    // The goal is still there when the project is opened again.
    expect(engine.store.kvGet<HistoryMessage[]>('chat.api', [])[0].content).toBe('Test the shop as alice');
  });
  it('on thorough depth is told what is left, three times at most, and on quick is not', async () => {
    await engine.dispatch(AGENT, 'leads.add', { title: 'Try the export', endpoint: '/api/export' }, { reason: 'r' });
    const { sent } = await run(() => ({ content: 'done' }));
    expect(sent).toHaveLength(4);
    expect(sent[1].at(-1)!.content).toMatch(/Leads with nothing sent: lead 1 \(Try the export\)/);
    await engine.dispatch(TESTER, 'task.setDepth', { depth: 'quick' });
    expect((await run(() => ({ content: 'done' }))).sent).toHaveLength(1);
  });
  it('a reply that was cut off is not taken for a finished one', async () => {
    await engine.dispatch(AGENT, 'leads.add', { title: 'Try the export', endpoint: '/api/export' }, { reason: 'r' });
    const { sent, agent } = await run(() => ({ content: 'half a sent' }), 'length');
    expect(sent).toHaveLength(1);
    expect(agent.chat().at(-1)!.text).toMatch(/ran out of room/);
  });
});

describe('built-in agent on the Claude API', () => {
  it('shortens a long conversation once, without old thinking, and a refusal after that goes back to the summary', async () => {
    vi.stubEnv('ANTHROPIC_API_KEY', 'test');
    const long = [{ role: 'user', content: 'Test the shop as alice' }, ...Array.from({ length: 60 }, (_, i) => [
      { role: 'assistant', content: [{ type: 'thinking', thinking: '', signature: `old${i}` }, { type: 'tool_use', id: `t${i}`, name: 'task_get', input: {} }] },
      { role: 'user', content: [{ type: 'tool_result', tool_use_id: `t${i}`, content: 'x'.repeat(10_000) }] },
    ]).flat(), { role: 'assistant', content: [{ type: 'text', text: 'done' }] }];
    engine.store.kvSet('chat.claude', long);
    const sent: any[][] = [];
    const replies = [
      { stop_reason: 'tool_use', content: [{ type: 'thinking', thinking: '', signature: 'new' }, { type: 'tool_use', id: 'n1', name: 'task_get', input: {} }] },
      { stop_reason: 'end_turn', content: [{ type: 'text', text: 'All tested' }] },
      { stop_reason: 'refusal', content: [], stop_details: { type: 'refusal', category: 'cyber' } },
    ];
    vi.stubGlobal('fetch', async (_url: unknown, init: { body: string }) => {
      sent.push(JSON.parse(init.body).messages);
      return new Response(JSON.stringify({ id: 'm', type: 'message', role: 'assistant', model: 'claude-opus-5-6', usage: { input_tokens: 1, output_tokens: 1 }, ...replies[Math.min(sent.length, 3) - 1] }), { headers: { 'content-type': 'application/json' } });
    });
    const agent = new BuiltInAgent(engine, fs.mkdtempSync(path.join(tmp, 'agent-')));
    agent.setProvider('anthropic');
    await engine.dispatch(TESTER, 'task.setDepth', { depth: 'quick' });
    await agent.say('Go on');
    expect(sent).toHaveLength(2);
    expect(sent[0][0].content).toBe('Test the shop as alice');
    expect(sent[0][1].content.startsWith(FROM_DELICTI)).toBe(true);
    expect(JSON.stringify(sent[0])).not.toContain('"thinking"');
    // From here on nothing already sent is changed, and new thinking is kept.
    expect(sent[1].slice(0, sent[0].length)).toEqual(sent[0]);
    expect(JSON.stringify(sent[1])).toContain('"signature":"new"');

    // Long again, and this time the model declines at once.
    engine.store.kvSet('chat.claude', long);
    agent.reload();
    await agent.say('Go on');
    const left = engine.store.kvGet<any[]>('chat.claude', []);
    expect(left).toHaveLength(2);
    expect(left[1].content.startsWith(FROM_DELICTI)).toBe(true);
    expect(agent.chat().at(-1)!.text).toMatch(/declined/);
  });
});

describe('sign-in guard', () => {
  it('holds the third try after two refusals, for that account only', async () => {
    await login('alice', 'wrong1'); await login('alice', 'wrong2');
    const before = engine.task.used.requests;
    const out = await login('Alice', 'right');
    expect(out.status).toBe('blocked');
    expect(out.message).toMatch(/could lock the account/);
    expect(logins).toHaveLength(2);
    expect(engine.task.used.requests).toBe(before);
    expect((await login('bob', 'right')).status).toBe('ok');
  });
  it('an accepted sign-in starts the count again, and the tester is never held', async () => {
    await login('alice', 'wrong'); await login('alice', 'right'); await login('alice', 'wrong');
    expect((await login('alice', 'wrong')).status).toBe('ok');
    expect((await login('alice', 'right')).status).toBe('blocked');
    expect((await login('alice', 'right', TESTER)).status).toBe('ok');
    expect((await login('alice', 'right')).status).toBe('ok');
  });
  it('lets an agent lock an account it made itself, and no other', async () => {
    const register = (path: string, user: string, password: string) => request(AGENT, `POST ${path}`, `name=Some+One&email=${user}&password=${password}`);
    const wrong = async (user: string) => { for (const i of [1, 2]) await login(user, `wrong${i}`); return (await login(user, 'wrong3')).status; };
    await register('/register', 'mine', 'right-1'); await login('mine', 'right-1');
    expect(await wrong('mine')).toBe('ok');
    // Registering says nothing about whose account it is when its password is not the one that works, or was never tried.
    await register('/register', 'admin', 'guess');
    expect(await wrong('admin')).toBe('blocked');
    await register('/register', 'boss', 'guess'); await login('boss', 'right-other');
    expect(await wrong('boss')).toBe('blocked');
    // A page that answers 200 may say that the name is taken.
    await register('/signup', 'old', 'right-1'); await login('old', 'right-1');
    expect(await wrong('old')).toBe('blocked');
    // An account that was signed in to and refused before is not new.
    await login('known', 'wrong'); await register('/register', 'known', 'right-1'); await login('known', 'right-1');
    expect(await wrong('known')).toBe('blocked');
  });
  it('sign-ins sent at the same time cannot slip past it', async () => {
    const out = await Promise.all([1, 2, 3, 4, 5].map((i) => login('alice', `wrong${i}`)));
    expect(out.filter((o) => o.status === 'ok')).toHaveLength(2);
    expect(logins).toHaveLength(2);
    expect(most).toBe(1);
  });
  it('lets one more through after 30 minutes', () => {
    const g = new SignInGuard(() => engine.store), a = { account: 'x', basic: false };
    g.note('h:1', a, 'refused', 0); g.note('h:1', a, 'refused', 0);
    expect(g.held('h:1', a, 29 * 60_000)).toBeTruthy();
    expect(g.held('h:1', a, 30 * 60_000)).toBeNull();
    g.note('h:1', a, 'refused', 30 * 60_000);
    expect(g.held('h:1', a, 31 * 60_000)).toBeTruthy();
  });
  it('tells a sign-in from other requests that hold a password', () => {
    const of = (line: string, head: string, body: string) => signInOf(parseRequest(`${line} HTTP/1.1\n${head}\n\n${body}`));
    expect(of('POST /v1/token', 'Content-Type: application/json', '{"user":"Carol","password":"p"}')?.account).toBe('carol');
    expect(of('POST /gql', 'Content-Type: application/json', '{"variables":{"input":{"email":"a@b.c","password":"p"}}}')?.account).toBe('a@b.c');
    expect(of('GET /', `Authorization: Basic ${Buffer.from('dan:pw').toString('base64')}`, '')).toEqual({ account: 'dan', basic: true });
    expect(of('POST /me', 'Content-Type: application/json', '{"password":"p","newPassword":"q"}')).toBeNull();
    expect(of('POST /me', 'Authorization: Bearer x\nContent-Type: application/json', '{"email":"a","password":"p"}')).toBeNull();
    expect(of('POST /login?pin=1234', 'X: y', '')).toBeNull();
    expect(of('POST /notes', 'Content-Type: application/json', '{"title":"x"}')).toBeNull();
  });
  it('reads redirects: back to the form is a refusal, away with a session is a success', () => {
    const req = parseRequest('POST /login HTTP/1.1\n\n'), a = { account: 'x', basic: false };
    expect(signInResult(req, a, { status: 302, headers: [['Location', '/login?error=1']] })).toBe('refused');
    expect(signInResult(req, a, { status: 302, headers: [['Location', '/'], ['Set-Cookie', 's=1']] })).toBe('accepted');
    expect(signInResult(req, a, { status: 500, headers: [] })).toBeNull();
    expect(signInResult(req, { ...a, basic: true }, { status: 403, headers: [] })).toBeNull();
  });
});

describe('rate limits', () => {
  it('reads how long to wait', () => {
    const at = (status: number, v?: string) => rateLimitWait({ status, headers: v ? [['Retry-After', v]] : [] }, 0);
    expect([at(429), at(429, '3'), at(429, '900'), at(503), at(503, '5'), at(200, '5')]).toEqual([10, 3, 60, null, 5, null]);
    expect(at(429, new Date(20_000).toUTCString())).toBe(20);
  });
  it('an agent request after a 429 waits as long as the target asked', async () => {
    busy = 1;
    await request(AGENT, 'GET /busy');
    const t = Date.now();
    await request(AGENT, 'GET /');
    expect(Date.now() - t).toBeGreaterThan(800);
  });
  it('a request waiting its turn is not sent once the tester takes over', async () => {
    busy = 1;
    await request(AGENT, 'GET /busy');
    const waiting = request(AGENT, 'GET /busy');
    await engine.dispatch(TESTER, 'task.takeOver');
    expect((await waiting).status).toBe('blocked');
    expect(hits).toBe(1);
  });
  it('is not taken for access being refused', () => {
    const r = (status: number, body: string) => ({ status, headers: [], body: Buffer.from(body) });
    expect(judge(r(200, 'olive-marker'), r(429, 'slow'), r(401, ''), ['olive-marker']).verdict).toBe('inconclusive');
  });
  it('is not taken for a fix by a retest', async () => {
    const id = ((await request(TESTER, 'GET /busy')).result as { id: number }).id;
    const f = engine.store.addFinding({ author: 'tester', kind: 'exposure', title: 't', status: 'confirmed', proof: 'p', evidence: { markersFound: ['olive-marker'] }, requestIds: [id], leadId: null });
    const retest = async () => ((await engine.dispatch(TESTER, 'findings.retest', { id: f })).result as { result: string }).result;
    busy = 1; expect(await retest()).toBe('still there');
    busy = 99; expect(await retest()).toBe('unclear');
  });
});
