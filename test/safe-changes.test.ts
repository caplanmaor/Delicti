import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { callTool, Engine, TESTER } from '../src/core/index.js';
import { skippedChecks } from '../src/core/coverage.js';
import { startLab, type Lab } from '../src/bench/lab.js';

const { BuiltInAgent } = await import('../src/main/agent.js');

// Against the real practice app, because the first real run overwrote one user's note as another and tried to delete it.
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-changes-'));
let lab: Lab, e: Engine, port: number, n = 0;
const call = (name: string, args: Record<string, unknown>) => callTool(e, 'script', name, { reason: 'test', ...args }) as Promise<any>;
const send = (line: string, as?: string, json?: unknown, headers = '') => call('sender_request', {
  target: { scheme: 'http', host: '127.0.0.1', port }, as,
  raw: `${line} HTTP/1.1\nHost: 127.0.0.1:${port}\n${headers}${json ? 'Content-Type: application/json\n' : ''}Connection: close\n\n${json ? JSON.stringify(json) : ''}`,
});
const note = async (id: number) => JSON.parse(e.store.getRequest((await send(`GET /api/notes/${id}`, 'bob')).result.id)!.respBody.toString());

beforeEach(async () => {
  lab = await startLab(process.cwd());
  port = lab.ports.notes;
  e = new Engine(path.join(tmp, `${++n}.db`));
  await e.dispatch(TESTER, 'scope.set', { include: [{ host: '127.0.0.1', port }], exclude: [] });
  await e.dispatch(TESTER, 'task.setLimits', { maxRequests: 500, maxRatePerSec: 100, maxSpendUsd: 1 });
  for (const [name, password] of [['alice', 'alice-pass-1'], ['bob', 'bob-pass-2']]) {
    const r = await send('POST /login', undefined, { user: name, password });
    await call('access_adoptSession', { name, requestId: r.result.id, markers: [`${name}@notes.test`] });
  }
});
afterEach(() => { e.close(); lab.stop(); vi.unstubAllEnvs(); vi.unstubAllGlobals(); });

describe('changes to records agents did not create', () => {
  it('are not sent, however the request is written', async () => {
    const before = await note(201);
    const used = e.task.used.requests;
    for (const [line, json, headers] of [
      ['PUT /api/notes/201', { title: 'hacked' }], ['DELETE /api/notes/201'], ['PATCH /api/users/2', { role: 'admin' }],
      ['PUT /api/notes/%32%30%31', { title: 'x' }], ['PUT /api/notes/999/../201', { title: 'x' }], ['PUT /api/notes//201/', { title: 'x' }],
      ['POST /api/notes/201', { title: 'x' }, 'X-HTTP-Method-Override: DELETE\n'], ['POST /api/notes/delete', { id: 201 }], ['GET /notes/delete.php?id=201'],
      ['DELETE /api/notes?id=201'], ['DELETE /api/notes', { ids: [201] }], ['PUT /api/users/bob', { name: 'x' }], ['DELETE /api/me'],
    ] as [string, unknown?, string?][]) expect([line, (await send(line, 'alice', json, headers)).status]).toEqual([line, 'blocked']);
    expect(e.task.used.requests).toBe(used);
    expect(await note(201)).toEqual(before);
  });
  it('do not stop ordinary work', async () => {
    expect((await send('POST /api/notes', 'alice', { title: 'a', owner: 2 })).status).toBe('ok');
    expect((await send('PUT /api/me', 'alice', { role: 'admin' })).status).toBe('ok');
    expect((await send('POST /oauth2/token', undefined, { grant: 'x' })).status).toBe('ok');
    expect((await send('POST /v2/search', 'alice', { id: 201 })).status).toBe('ok');
  });
  it('a record created here can be changed by anyone and deleted, but the same number of another kind cannot', async () => {
    const made = await send('POST /api/notes', 'alice', { title: 'mine' });
    const id = JSON.parse(e.store.getRequest(made.result.id)!.respBody.toString()).id;
    expect((await send(`PUT /api/notes/${id}`, 'bob', { title: 'b' })).status).toBe('ok');
    expect((await send(`PUT /api/users/${id}`, 'bob', { name: 'b' })).status).toBe('blocked');
    expect((await send(`DELETE /api/notes/${id}`, 'alice')).status).toBe('ok');
  });
  it('a test user may change their own record once it was read as them, but not delete it', async () => {
    await send('GET /api/users/1', 'bob'); // reading someone else's does not make it one's own
    expect((await send('PATCH /api/users/1', 'bob', { role: 'admin' })).status).toBe('blocked');
    await send('GET /api/users/2', 'bob');
    expect((await send('PATCH /api/users/2', 'bob', { role: 'admin' })).status).toBe('ok');
    expect((await send('PATCH /api/users/2', 'alice', { role: 'admin' })).status).toBe('blocked');
    expect((await send('DELETE /api/users/2', 'bob')).status).toBe('blocked');
  });
  it('a two-user replay that would change one is skipped before anything is sent', async () => {
    await send('GET /api/notes/101', 'alice');
    const put = await e.dispatch(TESTER, 'sender.request', { target: { scheme: 'http', host: '127.0.0.1', port }, as: 'alice', raw: `PUT /api/notes/101 HTTP/1.1\nHost: x\nContent-Type: application/json\n\n{"title":"t"}` });
    const used = e.task.used.requests;
    const r = await call('access_run', { requestIds: [(put as any).result.id], owner: 'alice', other: 'bob', includeUnsafe: true });
    expect(r.result.results[0].verdict).toBe('skipped');
    expect(e.task.used.requests).toBe(used);
  });
  it('the tester is never held back, and can allow agents too, which agents cannot', async () => {
    expect((await call('task_setChangeOthers', { on: true })).status).not.toBe('ok');
    expect((await e.dispatch(TESTER, 'sender.request', { target: { scheme: 'http', host: '127.0.0.1', port }, as: 'alice', raw: `PUT /api/notes/201 HTTP/1.1\nHost: x\n\n` })).status).toBe('ok');
    await e.dispatch(TESTER, 'task.setChangeOthers', { on: true });
    expect((await send('PUT /api/notes/201', 'alice', { title: 'x' })).status).toBe('ok');
  });
  it('say why without showing a secret, even one long enough to be cut short', async () => {
    for (const secret of ['EIQO5O6DQ7I5ZESMA775PDTVXI', 'Zk9'.repeat(40)]) {
      const hidden = e.redactor.redactText(`{"token":"${secret}"}`).slice(10, -2);
      const r = await send(`POST /api/notes/invitations/${hidden}`, 'bob');
      expect(r.status).toBe('blocked');
      expect(r.message).toContain('{{secret:');
      expect(r.message).not.toContain(secret.slice(0, 20));
    }
  });
  it('name a missing field plainly', async () => {
    expect((await call('leads_stop', { id: 1 })).message).toBe('"why" is missing');
  });
});

describe('a request sent as a test user', () => {
  it('keeps the blank lines inside an upload exactly as written', async () => {
    const body = '--b\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\n\r\nfirst\n\nsecond\r\n\r\nthird\r\n--b--\r\n';
    const r = await call('sender_request', { target: { scheme: 'http', host: '127.0.0.1', port }, as: 'alice', raw: `POST /api/notes HTTP/1.1\r\nHost: x\r\nContent-Type: multipart/form-data; boundary=b\r\n\r\n${body}` });
    expect(e.store.getRequest(r.result.id)!.reqBody.toString()).toBe(body);
  });
});

describe('checks a thorough run may not skip', () => {
  const guesses = ['admin', 'admin/users', 'export', 'debug', 'config', 'internal', 'health', 'backup', 'logs'];
  it('are named until the requests show they were made', async () => {
    await send('GET /api/users/2', 'bob');
    expect(skippedChecks(e).map((s) => s.short)).toEqual([`hidden addresses on 127.0.0.1:${port} not looked for`, 'extra fields on /api/users/2 not tried']);
    for (const g of guesses) await send(`GET /api/${g}`, 'bob');
    await send('PUT /api/users/2', 'bob', { role: 'admin' });
    expect(skippedChecks(e).map((s) => s.tell)).toEqual([expect.stringContaining('send PATCH to /api/users/2')]);
    await send('PATCH /api/users/2', 'bob', { role: 'user' });
    expect(skippedChecks(e)).toEqual([]);
  });
  it('send the built-in agent back to work, at most three times, and only on thorough', async () => {
    vi.stubEnv('OPENROUTER_API_KEY', 'test');
    const seen: string[] = [];
    vi.stubGlobal('fetch', async (_u: unknown, init: { body: string }) => {
      seen.push(JSON.parse(init.body).messages.at(-1).content);
      return new Response(JSON.stringify({ choices: [{ message: { content: 'All done.' }, finish_reason: 'stop' }] }));
    });
    const agent = new BuiltInAgent(e, fs.mkdtempSync(path.join(tmp, 'agent-')));
    agent.setProvider('openrouter');
    await agent.say('Test it');
    expect(seen).toHaveLength(4);
    expect(seen[1]).toMatch(/addresses that no page links to/);
    expect(agent.chat().find((c) => c.role === 'note')!.text).toMatch(/hidden addresses .* not looked for/);
    await e.dispatch(TESTER, 'task.setDepth', { depth: 'quick' });
    await agent.say('Again');
    expect(seen).toHaveLength(5);
  });
});
