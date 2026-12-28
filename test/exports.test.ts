import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { callTool, Engine, TESTER } from '../src/core/index.js';
import { coverageOf } from '../src/core/coverage.js';
import { graphOf } from '../src/core/leads.js';
import { zipText } from '../src/core/zip.js';

function zip(files: Record<string, string | Buffer>, opts: { size?: number; stored?: boolean } = {}): Buffer {
  const parts: Buffer[] = [], dir: Buffer[] = [];
  let at = 0;
  for (const [name, text] of Object.entries(files)) {
    const data = Buffer.from(text as string), packed = opts.stored ? data : zlib.deflateRawSync(data), n = Buffer.from(name);
    const head = Buffer.alloc(30), entry = Buffer.alloc(46);
    head.writeUInt32LE(0x04034b50, 0); head.writeUInt16LE(opts.stored ? 0 : 8, 8); head.writeUInt32LE(packed.length, 18); head.writeUInt32LE(data.length, 22); head.writeUInt16LE(n.length, 26);
    entry.writeUInt32LE(0x02014b50, 0); entry.writeUInt16LE(opts.stored ? 0 : 8, 10); entry.writeUInt32LE(packed.length, 20); entry.writeUInt32LE(opts.size ?? data.length, 24); entry.writeUInt16LE(n.length, 28); entry.writeUInt32LE(at, 42);
    parts.push(head, n, packed); dir.push(entry, n); at += 30 + n.length + packed.length;
  }
  const d = Buffer.concat(dir), end = Buffer.alloc(22), count = Object.keys(files).length;
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(count, 8); end.writeUInt16LE(count, 10); end.writeUInt32LE(d.length, 12); end.writeUInt32LE(at, 16);
  return Buffer.concat([...parts, d, end]);
}

describe('zip files', () => {
  it('are read, packed or not, and binary files inside are only named', () => {
    for (const stored of [true, false]) {
      const t = zipText(zip({ 'a.json': '{"x":1}', 'b.png': Buffer.from([0x89, 0, 1, 2]), 'dir/': '' }, { stored }))!;
      expect(t).toContain('--- a.json (7 bytes)\n{"x":1}');
      expect(t).toContain('--- b.png (4 bytes), binary');
    }
  });
  it('cannot use up memory, even when they lie about their size', () => {
    const big = zip({ 'bomb.txt': Buffer.alloc(50_000_000, 65) }, { size: 10 });
    expect(big.length).toBeLessThan(100_000);
    expect(zipText(big)).toContain('not unpacked');
    expect(zipText(zip(Object.fromEntries(Array.from({ length: 300 }, (_, i) => [`${i}.txt`, 'x']))))!).toContain('100 more files not shown');
  });
  it('that are damaged are treated as any other binary body', () => {
    const z = zip({ 'a.txt': 'hello' });
    expect(zipText(z.subarray(0, z.length - 30))).toBeNull();
    const bad = Buffer.from(z);
    bad.writeUInt32LE(0xfffffff0, bad.length - 6);
    expect(zipText(bad)).toBeNull();
    expect(zipText(Buffer.from('PK'))).toBeNull();
  });
});

describe('against an app that exports a zip and takes invitations', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-exports-'));
  let e: Engine, server: http.Server, port: number, n = 0;
  const call = (name: string, args: Record<string, unknown>) => callTool(e, 'script', name, { reason: 'test', ...args }) as Promise<any>;
  const send = (line: string, as?: string, json?: unknown) => call('sender_request', {
    target: { scheme: 'http', host: '127.0.0.1', port }, as,
    raw: `${line} HTTP/1.1\nHost: x\n${json ? 'Content-Type: application/json\n' : ''}\n${json ? JSON.stringify(json) : ''}`,
  });
  beforeEach(async () => {
    server = http.createServer((req, res) => {
      const user = /sid=(\w+)/.exec(req.headers.cookie ?? '')?.[1];
      if (req.url === '/login/alice' || req.url === '/login/bob') { res.setHeader('set-cookie', `sid=${req.url.slice(7)}`); return res.end('{}'); }
      if (!user) { res.statusCode = 401; return res.end(); }
      if (req.url === '/api/export/1') { res.setHeader('content-type', 'application/zip'); return res.end(zip({ 'notifiers.json': '{"url":"discord://alice-private-hook"}' })); }
      if (req.url === '/api/invitations' && req.method === 'POST') { res.statusCode = 201; return res.end('{"id":77,"token":"INVITETOKEN0123456789"}'); }
      if (req.url === '/api/invitations') return res.end('[{"id":5,"token":"SOMEONEELSES0123456789"}]');
      return res.end('{"ok":true}');
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    port = (server.address() as { port: number }).port;
    e = new Engine(path.join(tmp, `${++n}.db`));
    await e.dispatch(TESTER, 'scope.set', { include: [{ host: '127.0.0.1', port }], exclude: [] });
    await e.dispatch(TESTER, 'task.setLimits', { maxRequests: 100, maxRatePerSec: 100, maxSpendUsd: 1 });
    for (const name of ['alice', 'bob']) await call('access_adoptSession', { name, requestId: (await send(`GET /login/${name}`)).result.id, markers: [`${name}-private-hook`] });
  });
  afterEach(() => { e.close(); server.close(); });

  it('shows what is inside, and proves that another user gets it', async () => {
    const r = await send('GET /api/export/1', 'alice');
    expect(r.result.response).toContain('discord://alice-private-hook');
    const run = await call('access_run', { owner: 'alice', other: 'bob', requestIds: [r.result.id] });
    expect(run.result.results[0].verdict).toBe('confirmed');
    expect(JSON.stringify(await call('findings_report', {}))).toContain('alice-private-hook');
  });
  it('lets another user accept an invitation made here, and no other', async () => {
    await send('GET /api/invitations', 'alice');
    expect((await send('POST /api/invitations/INVITETOKEN0123456789', 'bob')).status).toBe('blocked');
    await send('POST /api/invitations', 'alice', { uses: 1 });
    expect((await send('POST /api/invitations/INVITETOKEN0123456789', 'bob')).status).toBe('ok');
    expect((await send('POST /api/invitations/SOMEONEELSES0123456789', 'bob')).status).toBe('blocked');
    expect((await send('DELETE /api/users/INVITETOKEN0123456789', 'bob')).status).toBe('blocked');
  });
});

describe('an app that answers everything with its start page', () => {
  it('does not turn guessed addresses into endpoints', async () => {
    const page = '<!doctype html><title>App</title>';
    const server = http.createServer((req, res) => {
      res.setHeader('content-type', 'text/html');
      res.end(req.url === '/admin' ? '<!doctype html><title>Admin</title>' : page);
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const port = (server.address() as { port: number }).port;
    const e = new Engine(path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-start-')), 'a.db'));
    try {
      await e.dispatch(TESTER, 'scope.set', { include: [{ host: '127.0.0.1', port }], exclude: [] });
      await e.dispatch(TESTER, 'task.setLimits', { maxRequests: 100, maxRatePerSec: 100, maxSpendUsd: 1 });
      const call = (name: string, args: Record<string, unknown>) => callTool(e, 'script', name, { reason: 'test', ...args }) as Promise<any>;
      const bulk = await call('bulk_save', { title: 'Guesses', target: { scheme: 'http', host: '127.0.0.1', port }, raw: 'GET /§x§ HTTP/1.1\nHost: x\nConnection: close\n\n', type: 'sniper', payloadSets: [['.env', 'metrics', 'debug', 'backup', 'admin']] });
      await call('bulk_run', { id: bulk.result.id });
      for (let i = 0; i < 50 && e.store.allRequests().filter((r) => r.status !== null).length < 5; i++) await new Promise((r) => setTimeout(r, 100));
      expect(e.store.allRequests()).toHaveLength(5);
      expect(coverageOf(e).rows.map((r) => r.path)).toEqual(['/admin']);
      expect(graphOf(e.store, e.scope).endpoints.map((x) => x.path)).toEqual(['/admin']);
    } finally { e.close(); server.close(); }
  });
});
