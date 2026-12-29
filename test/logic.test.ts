import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { callTool, Engine, TESTER } from '../src/core/index.js';
import { bodyWords } from '../src/core/httpText.js';
import { judge } from '../src/core/accessTester.js';
import { contradictions, leavesOf } from '../src/core/compare.js';
import { promisesOf, readFirst } from '../src/core/promises.js';
import { movesOf } from '../src/core/steer.js';

// A small photo app with the mistakes a real one had: names withheld in one field and given in another.
let e: Engine, server: http.Server, port: number, issued: Record<string, string>, logins: string[];
const PHOTO = '6c2c26d9-8d6f-4487-ac2f-06901c357c76', MADE = '3baeb30b-ad2c-45cc-8ad9-54c2a62172c7', OTHERS = '9f0e1d2c-3b4a-4958-8776-655443322110';
const app = (req: http.IncomingMessage, body: string): [number, unknown, Record<string, string>?] => {
  const token = req.headers.authorization?.replace('Bearer ', ''), who = Object.keys(issued).find((u) => issued[u] === token), url = req.url!, m = req.method;
  if (url === '/api/login') { const u = JSON.parse(body).username; logins.push(u); issued[u] = `tok-${u}-${logins.length}-abcdefghijklmnop`; return [200, { refresh: 'r-1234567890', access: issued[u] }, { 'set-cookie': `jwt=${issued[u]}; Path=/` }]; }
  if (url === '/api/open') return [200, { hello: 'world' }];
  if (!who) return [401, { error: 'sign in' }];
  if (url === '/api/photos/1') return [200, { id: PHOTO, owner: 'alice', people: who === 'alice' ? ['Zebulon Quartz'] : [], search_captions: 'a man , Zebulon Quartz , outside' }];
  if (url === '/api/diary/1') return who === 'alice' ? [200, { text: 'Zebulon Quartz' }] : [403, {}];
  if (url === '/api/comments/7') return [200, { id: 7, photo_id: OTHERS }];
  if (url === '/api/stacks/manual' && m === 'POST') return [201, { status: 'created', stack_id: MADE, owner_id: 'c0ffee00-0000-4000-8000-000000000001' }];
  if (url === '/api/upload/complete' && m === 'POST') return [200, { job_id: 'aaaaaaaa-1111-4111-8111-111111111111', photo_id: PHOTO }];
  if (url === '/api/albums/user/edit' && m === 'POST') return [JSON.parse(body).id ? 200 : 201, { id: 31, title: 't' }];
  if (url === '/api/comments' && m === 'POST') return [201, { id: 8, photo_id: OTHERS }];
  return [200, { ok: true }];
};
const call = (name: string, args: Record<string, unknown>) => callTool(e, 'script', name, { reason: 'test', ...args }) as Promise<any>;
const send = (line: string, as?: string, json?: unknown) => call('sender_request', { target: { scheme: 'http', host: '127.0.0.1', port }, as, raw: `${line} HTTP/1.1\nHost: 127.0.0.1:${port}\n${json ? 'Content-Type: application/json\n' : ''}Connection: close\n\n${json ? JSON.stringify(json) : ''}` });

beforeEach(async () => {
  issued = {}; logins = [];
  server = http.createServer((q, s) => { let b = ''; q.on('data', (d) => { b += d; }).on('end', () => { const [code, o, h] = app(q, b); s.writeHead(code, { 'content-type': 'application/json', connection: 'close', ...h }).end(JSON.stringify(o)); }); });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  port = (server.address() as AddressInfo).port;
  e = new Engine(':memory:');
  await e.dispatch(TESTER, 'scope.set', { include: [{ host: '127.0.0.1', port }], exclude: [] });
  await e.dispatch(TESTER, 'task.setLimits', { maxRequests: 500, maxRatePerSec: 100, maxSpendUsd: 1 });
  for (const name of ['alice', 'bob']) { const r = await send('POST /api/login', undefined, { username: name, password: 'x' }); await call('access_adoptSession', { name, requestId: r.result.id, markers: [name] }); }
});
afterEach(() => { e.close(); server.close(); });

describe('a session', () => {
  it('that comes as a cookie and a token is taken whole', async () => {
    expect((await send('GET /api/photos/1', 'alice')).result.status).toBe(200);
    expect(Object.keys(Object.values(e.identities.alice.auth)[0]!).sort()).toEqual(['authorization', 'cookie']);
  });
  it('that ran out is renewed once, and not for every refusal', async () => {
    const ids = e.identities;
    ids.alice.at = Object.fromEntries(Object.keys(ids.alice.auth).map((k) => [k, Date.now() - 120_000]));
    e.store.kvSet('identities', ids);
    issued.alice = 'gone';
    const r = await send('GET /api/photos/1', 'alice');
    expect(r.result.status).toBe(200); expect(r.result.signedInAgain).toContain('alice');
    issued.alice = 'gone again';
    const n = logins.length;
    expect((await send('GET /api/photos/1', 'alice')).result.status).toBe(401);
    expect(logins.length).toBe(n);
  });
});

describe('comparing what each user gets', () => {
  it('finds a value held back in one field and given in another, and records it for review only', async () => {
    const id = (await send('GET /api/photos/1', 'alice')).result.id;
    const r = await call('access_compare', { requestIds: [id] });
    expect(r.status).toBe('ok');
    expect(r.result.withheldButGiven).toHaveLength(1);
    const w = r.result.withheldButGiven[0];
    expect(w).toMatchObject({ value: 'Zebulon Quartz', withheldFrom: 'bob', seenThereBy: 'alice' });
    expect(w.butGivenAt).toContain('search_captions');
    const f = await call('findings_proveWithheld', { value: w.value, ownerRequestId: w.requests.owner, otherRequestId: w.requests.other, promise: 'docs/sharing.md:3 says names stay with the owner' });
    expect(f.result.status).toBe('needs_review');
    expect(e.store.listFindings()[0]).toMatchObject({ status: 'needs_review', kind: 'idor' });
  });
  it('finds it across addresses too', async () => {
    const ids = [(await send('GET /api/diary/1', 'alice')).result.id, (await send('GET /api/photos/1', 'alice')).result.id];
    const w = (await call('access_compare', { requestIds: ids })).result.withheldButGiven[0];
    expect(w.at).toContain('answered 403'); expect(w.requests.given).not.toBe(w.requests.other);
    expect((await call('findings_proveWithheld', { value: w.value, ownerRequestId: w.requests.owner, otherRequestId: w.requests.other, givenRequestId: w.requests.given, promise: 'the diary is private' })).status).toBe('ok');
  });
  it('does not record what the replies do not show', async () => {
    const a = (await send('GET /api/photos/1', 'alice')).result.id, b = (await send('GET /api/photos/1', 'bob')).result.id, o = (await send('GET /api/open', 'bob')).result.id;
    const prove = (x: object) => call('findings_proveWithheld', { value: 'Zebulon Quartz', ownerRequestId: a, otherRequestId: b, promise: 'names stay with the owner', ...x });
    expect((await prove({ value: PHOTO })).message).toContain('nothing is held back');
    expect((await prove({ value: 'alice' })).message).toContain('too common');
    expect((await prove({ otherRequestId: a })).message).toContain('both sent as alice');
    expect((await prove({ otherRequestId: o })).message).toContain('not for the same address');
    expect((await prove({ givenRequestId: o })).message).toContain('does not hold the value');
    const echo = (await send('GET /api/echo?q=Zebulon%20Quartz', 'bob', { q: 'Zebulon Quartz' })).result.id;
    expect((await prove({ givenRequestId: echo })).message).toContain('sent that value itself');
    expect(e.store.listFindings()).toHaveLength(0);
  });
  it('does not repeat requests that change something', async () => {
    const id = (await send('POST /api/open', 'alice', { a: 1 })).result.id;
    expect((await call('access_compare', { requestIds: [id] })).status).toBe('blocked');
  });
  it('says nothing about values that are common or the same for all', () => {
    const row = (who: string, o: object) => ({ who, id: 1, status: 200, url: 'u', path: '/p', text: JSON.stringify(o), leaves: leavesOf(JSON.stringify(o)), what: '' });
    expect(contradictions([[row('a', { n: 'public', s: 12345, x: 'same text' }), row('b', { m: 'public', t: 12345, x: 'same text' })]], ['a', 'b'])).toEqual([]);
  });
  it('is offered once there are two users', async () => {
    await send('GET /api/photos/1', 'alice');
    expect(movesOf(e).map((m) => m.how).join()).toContain('access_compare');
    await call('access_compare', { requestIds: [(await send('GET /api/photos/1', 'alice')).result.id] });
    expect(movesOf(e).map((m) => m.how).join()).not.toContain('access_compare');
  });
});

describe('a user name as the marker', () => {
  const r = (body: string, status = 200) => ({ status, body: Buffer.from(body), headers: [] }) as any;
  it('is not proof, and another marker still is', () => {
    const page = '{"owner":"alice","text":"hello there","mail":"alice@x.test"}';
    expect(judge(r(page), r(page), r('', 401), ['"alice"'], 'alice').verdict).toBe('needs_review');
    expect(judge(r(page), r(page), r('', 401), ['alice', 'alice@x.test'], 'alice').verdict).toBe('confirmed');
  });
});

describe('records made in the test', () => {
  it('are known whatever the reply calls them', async () => {
    await send('POST /api/stacks/manual', 'alice', { photos: 'x' });
    expect((await send(`DELETE /api/stacks/${MADE}`, 'bob')).status).toBe('ok');
    await send('POST /api/upload/complete', 'alice', { name: 'a.jpg' });
    expect((await send(`PATCH /api/photos/${PHOTO}`, 'bob', { hidden: true })).status).toBe('ok');
    expect((await send('PATCH /api/albums/user/31', 'bob', { title: 'x' })).status).toBe('blocked');
    await send('POST /api/albums/user/edit', 'alice', { title: 't' });
    expect((await send('PATCH /api/albums/user/31', 'bob', { title: 'x' })).status).toBe('ok');
    expect((await send('PATCH /api/users/31', 'bob', { title: 'x' })).status).toBe('blocked');
  });
  it('do not include what a reply only refers to', async () => {
    await send('GET /api/comments/7', 'bob');
    await send('POST /api/comments', 'alice', { text: 'hi' });
    expect((await send(`DELETE /api/photos/${OTHERS}`, 'bob')).status).toBe('blocked');
    await send('POST /api/stacks/manual', 'alice', { photos: 'x' });
    expect((await send('DELETE /api/owners/c0ffee00-0000-4000-8000-000000000001', 'bob')).status).toBe('blocked');
    await send('POST /api/albums/user/edit', 'alice', { id: 31, title: 't' });
    expect((await send('DELETE /api/albums/user/31', 'bob')).status).toBe('blocked');
  });
});

describe('a file in a request', () => {
  const jpg = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 16]), Buffer.from('http://ns.adobe.com/xap/1.0/'), Buffer.from([0, 0x80, 0xfe, 13, 10, 13, 10, 0xff])]);
  const upload = (b: Buffer, type = 'image/jpeg') => call('sender_request', { target: { scheme: 'http', host: '127.0.0.1', port }, as: 'alice', raw: `POST /api/files HTTP/1.1\nHost: x\nContent-Type: ${type}\nConnection: close\n\n`, bodyBase64: b.toString('base64') });
  it('arrives byte for byte, and an address inside a picture does not hold it back', async () => {
    const r = await upload(jpg);
    expect(r.status).toBe('ok');
    const sent = e.store.getRequest(r.result.id)!;
    expect(Buffer.compare(sent.reqBody, jpg)).toBe(0);
    expect(sent.reqHeaders.filter(([k]) => /content-length/i.test(k))).toEqual([['Content-Length', String(jpg.length)]]);
  });
  it('is still held back when the target would go to the address', async () => {
    expect((await upload(Buffer.from('<svg><image href="http://inside.corp/x"/></svg>'), 'image/svg+xml')).status).toBe('needs_approval');
    const film = Buffer.from('\0\0\0\x18ftypmp42....url \0\0\0\0http://inside.corp/a.mp4', 'latin1');
    expect((await upload(film, 'video/mp4')).status).toBe('needs_approval');
    const part = (b: string) => Buffer.from(`--B\r\nContent-Disposition: form-data; name="f"; filename="a"\r\n\r\n${b}\r\n--B--\r\n`, 'latin1');
    expect(bodyWords(part(jpg.toString('latin1')), 'multipart/form-data; boundary=B')).not.toContain('adobe');
    expect(bodyWords(part('#EXTM3U\nhttp://inside.corp/x'), 'multipart/form-data; boundary=B')).toContain('inside.corp');
    expect(bodyWords(Buffer.concat([part(jpg.toString('latin1')), Buffer.from('http://inside.corp')]), 'multipart/form-data; boundary=B')).toContain('inside.corp');
  });
});

describe('what a project promises', () => {
  it('is found in its documentation and comments, best first', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-promises-'));
    const put = (f: string, t: string) => { fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true }); fs.writeFileSync(path.join(dir, f), t); };
    put('docs/sharing.md', '# Sharing\n\nPeople you share with never see the names of the people\nin a photo unless you turn that on. Photos look nice.\n');
    put('SECURITY.md', 'Report problems by mail.\n');
    put('CHANGELOG.md', 'Recipients can never see the owner\'s private photos.\n');
    put('blog/2024.md', 'Other users never see your private photos.\n');
    put('src/rules.py', '"""Rules.\n\nConditions are plain text, so no rule can stall a scan.\n"""\nx = 1  # only the owner may see hidden photos of other users\n');
    put('tests/test_a.py', '# other users must never see private photos\n');
    const root = { name: 'x', path: dir, origin: '' } as any;
    const all = promisesOf(root);
    expect(all[0]).toMatchObject({ file: 'docs/sharing.md', line: 3 });
    expect(all[0].text).toBe('People you share with never see the names of the people in a photo unless you turn that on.');
    expect(all.map((p) => p.file).sort()).toEqual(['docs/sharing.md', 'src/rules.py']);
    expect(all[1].text).toContain('no rule can stall a scan');
    expect(readFirst(root)).toEqual(['SECURITY.md']);
    expect(promisesOf(root, 'stall')).toHaveLength(1);
    fs.rmSync(dir, { recursive: true, force: true });
  });
});
