import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { callTool, Engine, TESTER } from '../src/core/index.js';
import { coverageOf, unfinishedWork, type Check } from '../src/core/coverage.js';
import { memoryOf } from '../src/core/memory.js';
import { startLab, type Lab } from '../src/bench/lab.js';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-coverage-'));
let lab: Lab, e: Engine, port: number, n = 0;
const call = (name: string, args: Record<string, unknown> = {}) => callTool(e, 'script', name, name === 'leads_coverage' ? args : { reason: 'test', ...args }) as Promise<any>;
const send = async (line: string, as?: string, json?: unknown, leadId?: number) => {
  const r = await call('sender_request', {
    target: { scheme: 'http', host: '127.0.0.1', port }, as, leadId,
    raw: `${line} HTTP/1.1\nHost: 127.0.0.1:${port}\n${json ? 'Content-Type: application/json\n' : ''}Connection: close\n\n${json ? JSON.stringify(json) : ''}`,
  });
  expect(r.status).toBe('ok');
  return r.result.id as number;
};
const state = (p: string, c: Check) => coverageOf(e).rows.find((r) => r.path === p)?.checks[c].state;

beforeEach(async () => {
  lab = await startLab(process.cwd());
  port = lab.ports.notes;
  e = new Engine(path.join(tmp, `${++n}.db`));
  await e.dispatch(TESTER, 'scope.set', { include: [{ host: '127.0.0.1', port }], exclude: [] });
  await e.dispatch(TESTER, 'task.setLimits', { maxRequests: 500, maxRatePerSec: 100, maxSpendUsd: 1 });
  for (const [name, password] of [['alice', 'alice-pass-1'], ['bob', 'bob-pass-2']]) {
    const id = await send('POST /login', undefined, { user: name, password });
    await call('access_adoptSession', { name, requestId: id, markers: [`${name}@notes.test`] });
  }
});
afterEach(() => { e.close(); lab.stop(); });

describe('coverage', () => {
  it('ticks a check only when the request that makes it was sent', async () => {
    const P = '/api/notes/{id}';
    await send('GET /api/notes/101', 'alice');
    expect([state(P, 'users'), state(P, 'signedOut'), state(P, 'change')]).toEqual(['open', 'open', 'open']);
    // Another record of the same kind is not the same record read by somebody else.
    await send('GET /api/notes/201', 'bob');
    expect(state(P, 'users')).toBe('open');
    await send('GET /api/notes/101');
    expect(state(P, 'signedOut')).toBe('done');
    await send('GET /api/notes/101', 'bob');
    expect(state(P, 'users')).toBe('done');
    // What a lead claims changes nothing.
    await call('leads_add', { title: 'Bob can change it', endpoint: P });
    expect(state(P, 'change')).toBe('open');
  });
  it('marks hostile input and extra fields', async () => {
    await send('GET /search?q=milk', 'alice');
    expect(state('/search', 'input')).toBe('open');
    await send('GET /search?q=%3Cb%3E', 'alice');
    expect(state('/search', 'input')).toBe('done');
    await send('GET /api/users/2', 'bob');
    expect(state('/api/users/{id}', 'fields')).toBe('open');
    await send('PUT /api/users/2', 'bob', { role: 'admin' });
    await send('PATCH /api/users/2', 'bob', { role: 'user' });
    expect(state('/api/users/{id}', 'fields')).toBe('done');
  });
  it('sign-in and missing pages are not counted, and ignores what is out of scope', async () => {
    await send('GET /nope', 'alice');
    expect(state('/nope', 'users')).toBeUndefined();
    expect(Object.values(coverageOf(e).rows.find((r) => r.path === '/login')!.checks).map((c) => c.state).slice(0, 3)).toEqual(['na', 'na', 'na']);
    await e.dispatch(TESTER, 'scope.set', { include: [], exclude: [] });
    expect(coverageOf(e).rows).toEqual([]);
  });
  it('after a finding, names the same endpoint and its neighbours until they are checked', async () => {
    const read = await send('GET /api/notes/101', 'alice');
    await send('GET /api/users/2', 'bob');
    expect(coverageOf(e).neighbours).toEqual([]);
    const lead = (await call('leads_add', { title: 'Notes', endpoint: '/api/notes/{id}' })).result.id;
    await call('access_run', { owner: 'alice', other: 'bob', requestIds: [read], leadId: lead });
    const c = (await call('leads_coverage')).result;
    expect(c.neighbours[0]).toMatchObject({ path: '/api/notes/{id}', check: 'change' });
    expect(c.neighbours).toContainEqual(expect.objectContaining({ path: '/api/users/{id}', check: 'users' }));
    expect(c.next).toMatch(/The problem in finding \d+ is often repeated next to it/);
    // The check that the last real run missed.
    const made = JSON.parse(e.store.getRequest(await send('POST /api/notes', 'alice', { title: 'alice@notes.test' }))!.respBody.toString()).id;
    const put = await send(`PUT /api/notes/${made}`, 'alice', { title: 'alice@notes.test' });
    await call('access_run', { owner: 'alice', other: 'bob', requestIds: [put], includeUnsafe: true, leadId: lead });
    expect(state('/api/notes/{id}', 'change')).toBe('found');
    expect(coverageOf(e).neighbours.some((x) => x.path === '/api/notes/{id}')).toBe(false);
  });
  it('is in the report, which also says what was left out', async () => {
    await send('GET /api/notes/101', 'alice');
    const md = (await call('findings_report')).result.markdown as string;
    expect(md).toContain('## What was checked');
    expect(md).toMatch(/`\/api\/notes\/\{id\}` \| \*\*Not checked\*\*/);
    expect(md).toContain('Left to do:');
    expect(unfinishedWork(e)!.tell).toMatch(/as the other/);
  });
  it('a dead end says who was refused and how, everywhere it is shown', async () => {
    const lead = (await call('leads_add', { title: 'Admin list', endpoint: '/api/admin/users' })).result.id;
    await send('GET /api/admin/users', undefined, undefined, lead);
    const out = await call('leads_stop', { id: lead, why: 'Refused' });
    expect(out.result.testedOnly).toMatch(/^GET signed out: \d+$/);
    expect(memoryOf(e)).toContain(`Tested only: ${out.result.testedOnly}`);
  });
  it('stays quick on a large project', async () => {
    e.store.db.exec('BEGIN');
    for (let i = 0; i < 20_000; i++) e.store.insertRequest({ source: 'proxy', author: 'tester', method: 'GET', target: { scheme: 'http', host: '127.0.0.1', port }, path: `/api/x${i % 300}/${i}?q=1`, reqHeaders: [], reqBody: Buffer.alloc(0), rawRequest: Buffer.alloc(0) } as any);
    e.store.db.exec("UPDATE requests SET status = 200; COMMIT");
    coverageOf(e);
    const t = performance.now();
    coverageOf(e);
    const ms = performance.now() - t;
    console.log(`second pass over 20,000 requests: ${Math.round(ms)} ms`);
    expect(ms).toBeLessThan(1500);
    // The window is not made to wait for it on every request, and is told when to ask again. An agent always gets the current state.
    const ask = async () => (await e.dispatch(TESTER, 'leads.coverage', { all: true })).result as any;
    expect((await ask()).againInMs).toBeUndefined();
    const s = performance.now();
    expect((await ask()).againInMs).toBeGreaterThan(0);
    expect(performance.now() - s).toBeLessThan(50);
    expect((await call('leads_coverage')).result.againInMs).toBeUndefined();
  }, 30_000);
});
