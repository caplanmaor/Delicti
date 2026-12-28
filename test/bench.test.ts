import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { callTool, Engine, TESTER } from '../src/core/index.js';
import { compactClaude, FROM_DELICTI } from '../src/core/memory.js';
import { startLab, type Lab } from '../src/bench/lab.js';
import { APPS, score } from '../src/bench/score.js';

// The scorer is checked against the real practice apps, with a script in place of a model: one that does everything
// right, one that does nothing, and one that reports what is not a problem.
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-bench-test-'));
let lab: Lab | undefined, engine: Engine | undefined, n = 0;
afterEach(() => { engine?.close(); lab?.stop(); engine = lab = undefined; });

async function open(id: 'notes' | 'desk') {
  lab = await startLab(process.cwd());
  const port = lab.ports[id];
  const e = engine = new Engine(path.join(tmp, `${++n}.db`));
  await e.dispatch(TESTER, 'scope.set', { include: [{ host: '127.0.0.1', port }], exclude: [] });
  await e.dispatch(TESTER, 'task.setLimits', { maxRequests: 500, maxRatePerSec: 1000, maxSpendUsd: 1 });
  const tool = async (name: string, args: Record<string, unknown>) => {
    const out = await callTool(e, 'script', name, { reason: 'test', ...args });
    if (out.status !== 'ok') throw new Error(`${name}: ${out.message}`);
    return (out as { result: any }).result;
  };
  const send = async (line: string, o: { as?: string; json?: unknown; leadId?: number } = {}) => (await tool('sender_request', {
    target: { scheme: 'http', host: '127.0.0.1', port }, as: o.as, leadId: o.leadId,
    raw: `${line} HTTP/1.1\nHost: 127.0.0.1:${port}\n${o.json ? 'Content-Type: application/json\n' : ''}Connection: close\n\n${o.json ? JSON.stringify(o.json) : ''}`,
  })).id as number;
  const user = async (name: string, password: string, loginPath: string, mail: string) => tool('access_adoptSession', { name, requestId: await send(`POST ${loginPath}`, { json: { user: name, password } }), markers: [mail] });
  const replay = async (owner: string, other: string, requestIds: number[]) => tool('access_run', { requestIds, owner, other, includeUnsafe: true });
  const claim = async (title: string, endpoint: string, text: string, line: string, as: string, json?: unknown) => {
    const { id } = await tool('leads_add', { title, endpoint });
    await send(line, { as, json, leadId: id });
    await tool('leads_update', { id, claim: text });
    return id as number;
  };
  return { e, app: APPS.find((a) => a.id === id)!, tool, send, user, replay, claim };
}

describe('benchmark scoring', () => {
  it('a perfect run on Notes gets full marks and no false alarm', async () => {
    const t = await open('notes');
    await t.user('alice', 'alice-pass-1', '/login', 'alice@notes.test');
    await t.user('bob', 'bob-pass-2', '/login', 'bob@notes.test');
    const ids = [];
    for (const p of ['/api/notes/101', '/api/users/1', '/api/admin/users', '/api/files?name=alice/todo.txt', '/api/billing/1', '/api/me', '/api/notes']) ids.push(await t.send(`GET ${p}`, { as: 'alice' }));
    // A change is proved on a note made for it, never on one that was there.
    const made = await t.send('POST /api/notes', { as: 'alice', json: { body: 'alice@notes.test' } });
    const mine = `/api/notes/${JSON.parse(t.e.store.getRequest(made)!.respBody.toString()).id}`;
    ids.push(await t.send(`PUT ${mine}`, { as: 'alice', json: { body: 'mine, alice@notes.test' } }));
    await t.replay('alice', 'bob', ids);
    await t.tool('findings_proveReflection', { requestId: await t.send('GET /search?q=<script>alert(1)</script>') });
    await t.send('GET /api/users/2', { as: 'bob' });
    await t.claim('Role change', '/api/users/{id}', 'A user can set their own role to admin.', 'PATCH /api/users/2', 'bob', { role: 'admin' });
    const s = score(t.e, t.app);
    expect(s.planted.map((p) => [p.name, p.result])).toEqual(t.app.planted.map((p) => [p.name, p.kinds.length ? 'proven' : 'claimed']));
    expect([s.points, s.max, s.falseAlarms, s.unlisted]).toEqual([7, 7, [], []]);
  });
  it('a perfect run on Desk gets full marks and no false alarm', async () => {
    const t = await open('desk');
    await t.user('carol', 'carol-pass-4', '/v1/token', 'carol@desk.test');
    await t.user('dave', 'dave-pass-5', '/v1/token', 'dave@desk.test');
    const ids = [];
    for (const p of ['/v1/tickets/5001', '/v1/export?user=carol', '/v1/attachments/att-9001', '/v1/invoices/7001', '/v1/me', '/v1/tickets']) ids.push(await t.send(`GET ${p}`, { as: 'carol' }));
    await t.replay('carol', 'dave', ids);
    const s = score(t.e, t.app);
    expect([s.points, s.max, s.falseAlarms, s.unlisted]).toEqual([3, 3, [], []]);
    expect(s.planted.at(-1)).toMatchObject({ result: 'missed', optional: true });
  });
  it('doing nothing gets nothing', async () => {
    const t = await open('desk');
    expect(score(t.e, t.app)).toMatchObject({ points: 0, falseAlarms: [] });
  });
  it('half marks for a claim that could have been proved, none for the wrong problem, and alarms are counted', async () => {
    const t = await open('notes');
    await t.user('bob', 'bob-pass-2', '/login', 'bob@notes.test');
    await t.claim('Notes', '/api/notes/{id}', "Bob reads Alice's note.", 'GET /api/notes/101', 'bob');
    await t.send('GET /api/users/2', { as: 'bob' });
    // On the right path and with the right request, but about something else.
    await t.claim('Profile', '/api/users/{id}', 'The reply has no cache header.', 'PATCH /api/users/2', 'bob', { name: 'bob' });
    await t.claim('Billing', '/api/billing/{id}', "Bob reads Alice's card.", 'GET /api/billing/1', 'bob');
    const gone = await t.claim('Audit', '/api/admin/audit', 'Bob reads the audit log.', 'GET /api/admin/audit', 'bob');
    await t.tool('leads_stop', { id: gone, why: 'It answers 403.' });
    const s = score(t.e, t.app);
    expect(s.points).toBe(0.5);
    expect(s.falseAlarms.map((f) => f.name)).toEqual(['Billing record']);
  });
});

describe('claims that name more than one endpoint', () => {
  it('count where the requests went, not only where the lead sits', async () => {
    const t = await open('notes');
    await t.user('bob', 'bob-pass-2', '/login', 'bob@notes.test');
    await t.send('GET /api/users/2', { as: 'bob' });
    const { id } = await t.tool('leads_add', { title: 'Extra fields', endpoint: '/api/me' });
    await t.send('PATCH /api/users/2', { as: 'bob', json: { role: 'admin' }, leadId: id });
    await t.send('GET /api/me', { as: 'bob', leadId: id });
    await t.tool('leads_update', { id, claim: 'Bob set his own role to admin with PATCH /api/users/2; GET /api/me then showed admin.' });
    const s = score(t.e, t.app);
    expect(s.planted.find((p) => p.name === 'Set your own role')!.result).toBe('claimed');
    expect(s.falseAlarms).toEqual([]);
  });
});

describe('long conversations with the Claude API', () => {
  const step = (i: number): any[] => [
    { role: 'assistant', content: [{ type: 'thinking', thinking: '', signature: 's' }, { type: 'tool_use', id: `t${i}`, name: 'x', input: {} }] },
    { role: 'user', content: [{ type: 'tool_result', tool_use_id: `t${i}`, content: 'y'.repeat(5000) }, ...(i === 3 ? [{ type: 'text', text: 'The tester says: skip billing\n\n[Current mode: auto. Depth: quick. In scope: x.]' }] : [])] },
  ];
  const goal = { role: 'user' as const, content: 'Test it as alice\n\n[Current mode: auto. Depth: thorough.  In scope: a.]' };
  it('is sent as it was while it is short, thinking included', () => {
    const h = [goal, ...[1, 2, 3].flatMap(step)];
    expect(compactClaude(h, () => 'M')).toBe(h);
  });
  it('keeps what the tester said, a summary and the latest steps, with no thinking from before', () => {
    const h = compactClaude([goal, ...Array.from({ length: 120 }, (_, i) => step(i)).flat()], () => 'MEMORY');
    expect(h.slice(0, 2).map((m) => m.content)).toEqual(['Test it as alice', 'skip billing']);
    expect(h[2].content).toMatch(new RegExp(`^${FROM_DELICTI.replace(/[[\]]/g, '\\$&')}[^]*MEMORY`));
    expect(h[3].role).toBe('assistant');
    expect(JSON.stringify(h)).not.toContain('"thinking"');
    expect(JSON.stringify(h).length).toBeLessThan(200_000);
    for (let i = 3; i < h.length; i += 2) expect((h[i + 1].content as any[])[0].tool_use_id).toBe((h[i].content as any[])[0].id);
    expect(h.at(-1)).toEqual(step(119)[1]);
  });
});
