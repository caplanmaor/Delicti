import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { gather, maybeKnown, placesIn, placesOf, reconOf, repoOf } from '../src/core/recon.js';
import { Engine, TESTER } from '../src/core/index.js';
import { partsNotThere } from '../src/core/source.js';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-recon-')), dir = path.join(tmp, 'lib');
const git = (...a: string[]) => execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', ...a], { encoding: 'utf8' });
const put = (f: string, s: string) => { fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true }); fs.writeFileSync(path.join(dir, f), s); };
const commit = (m: string) => { git('add', '-A'); git('commit', '-q', '-m', m); };
const code = (check: string, extra = '') => `#include "q.h"\n\nint queue_push(struct q *q, int n)\n{\n  int i = 0;\n  int j = 1;\n  int k = 2;\n  ${check}\n  return q->a[n];\n}\n\nnamespace web {\n  void Server::HandleLogin(int a)\n  {\n    int x = 0;\n    int y = 0;\n    int z = 0;\n    ${extra}\n    use(a);\n  }\n}\n`;
const root = { name: 'lib', path: dir, origin: 'https://github.com/acme/lib' };

beforeAll(() => {
  fs.mkdirSync(dir); git('init', '-q', '-b', 'main');
  put('src/q.cpp', code('')); put('docs/x.md', 'x'); commit('First version');
  put('src/q.cpp', code('if (n > 9) return 0;')); commit('Fix buffer overflow in the queue');
  put('package.json', '{}'); commit('chore(deps): bump thing to fix a vulnerability');
  git('checkout', '-q', '-b', 'next');
  put('src/q.cpp', code('if (n > 9) return 0;', 'if (a < 0) return;')); commit('Fix authentication bypass in login');
  put('src/other.cpp', 'int other_thing(int a)\n{\n  return a;\n}\n'); commit('Fix crash in other (#7)');
  git('checkout', '-q', 'main');
  put('src/other.cpp', 'int other_thing(int a)\n{\n  return a;\n}\n'); commit('Fix crash in other');
});
afterAll(() => { try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* still open on Windows */ } });

/** Stands in for GitHub and OSV. */
const fake = (o: { visible?: number; asked?: string[] } = {}) => async (url: string, body?: unknown) => {
  o.asked?.push(url + (body ? JSON.stringify(body) : ''));
  if (url.endsWith('/repos/acme/lib')) return { status: o.visible ?? 200, json: { private: false } };
  if (url.includes('security-advisories')) return { status: 200, json: [{ ghsa_id: 'GHSA-1', cve_id: 'CVE-2026-1', summary: 'Overflow in queue_push', description: '', published_at: '2026-10-01T00:00:00Z', vulnerabilities: [{ patched_versions: 'none' }] }] };
  if (url.includes('osv.dev')) return { status: 200, json: { vulns: [{ id: 'CVE-2026-1', details: 'the same one' }, { id: 'OSV-2', aliases: ['CVE-2026-2'], details: 'Overflow elsewhere', published: '2026-01-01' }] } };
  return { status: 200, json: { items: [{ number: 5, title: 'Heap overflow in queue_push after wraparound', body: 'x', state: 'open', created_at: '2026-11-01', html_url: 'https://github.com/acme/lib/issues/5' }, { number: 6, title: 'chore(deps): bump x, vulnerability', body: '', state: 'open', created_at: '2026-11-01', pull_request: {} }, { number: 8, title: 'Nice colours', body: '', state: 'open', created_at: '2026-11-01' }] } };
};

describe('what is already known about a project', () => {
  it('reads fixes and where they were made, also in an indented method', async () => {
    const r = await gather(root, false);
    expect(r.items.filter((i) => i.kind === 'fix').map((i) => i.title)).toEqual(['Fix crash in other', 'Fix buffer overflow in the queue']);
    expect(r.items.find((i) => /queue/.test(i.title))!.places).toEqual([{ file: 'src/q.cpp', fn: 'queue_push' }]);
    // Only in the other branch. The one that was carried over is not named again.
    expect(r.items.filter((i) => i.kind === 'unmerged')).toMatchObject([{ title: 'Fix authentication bypass in login', places: [{ file: 'src/q.cpp', fn: 'HandleLogin' }] }]);
    expect(r).toMatchObject({ online: 'off', commits: 4, repo: 'acme/lib' });
  });
  it('puts reports and advisories together, once each, and ranks the places', async () => {
    const r = await gather(root, true, fake());
    expect(r.items.filter((i) => i.kind !== 'fix' && i.kind !== 'unmerged').map((i) => [i.ref, i.state])).toEqual(expect.arrayContaining([['CVE-2026-1', 'no fixed version named'], ['CVE-2026-2', 'published'], ['#5', 'open']]));
    expect(r.items.filter((i) => /^(CVE|OSV|GHSA|#)/.test(i.ref))).toHaveLength(3);
    expect(placesOf(root, r)[0]).toMatchObject({ file: 'src/q.cpp', fn: 'queue_push' });
  });
  it('asks nothing about a project that is not public, and nothing at all when turned off', async () => {
    const asked: string[] = [];
    expect((await gather(root, true, fake({ visible: 404, asked }))).online).toBe('not public');
    expect(asked).toEqual(['https://api.github.com/repos/acme/lib']);
    asked.length = 0;
    await gather(root, false, fake({ asked }));
    expect(asked).toEqual([]);
  });
  it('says so when there is no history, and keeps out of the history of a folder above', async () => {
    const r = await gather({ name: 's', path: path.join(dir, 'src'), origin: null }, true, fake());
    expect(r).toMatchObject({ commits: 0, items: [], online: 'no address' });
    expect(r.notes.join(' ')).toMatch(/part of another git repository/);
  });
  it('does not let the repository run a program', async () => {
    const mark = path.join(tmp, 'ran').replaceAll('\\', '/');
    for (const k of ['core.fsmonitor', 'diff.external', 'core.pager', 'diff.delicti.command', 'diff.delicti.textconv']) git('config', k, `sh -c "echo x > '${mark}'"`);
    await gather(root, false);
    expect(fs.existsSync(mark)).toBe(false);
    for (const k of ['core.fsmonitor', 'diff.external', 'core.pager', 'diff.delicti.command', 'diff.delicti.textconv']) git('config', '--unset', k);
  });
  it('compares a crash with what was reported about the same function', async () => {
    const e = new Engine(':memory:');
    try {
      await e.dispatch(TESTER, 'recon.setOnline', { on: false });
      await e.dispatch(TESTER, 'source.add', { path: dir });
      expect((await e.dispatch(TESTER, 'recon.run', {})).status).toBe('ok');
      e.store.kvSet('recon:lib', await gather(root, true, fake()));
      expect(reconOf(e, 'lib')!.items.length).toBeGreaterThan(4);
      const known = maybeKnown(e, { leadId: null, evidence: { trace: '    #0 0x5 in queue_push /src/src/q.cpp:9:3\n    #1 0x5 in main /src/m.c:1:1' } } as any);
      expect(known.map((k) => k.ref)).toContain('#5');
      expect(maybeKnown(e, { leadId: null, evidence: { trace: '    #0 0x5 in another_one /src/src/z.c:9:3' } } as any)).toEqual([]);
      // Part of a reference is enough when it can only mean one.
      const whole = reconOf(e, 'lib')!.items.find((i) => i.kind === 'fix')!.ref;
      expect((await e.dispatch(TESTER, 'recon.show', { ref: whole.slice(0, Math.max(4, whole.length - 1)) })).result).toMatchObject({ ref: whole });
      expect((await e.dispatch(TESTER, 'recon.show', { ref: 'zzzz' })).status).toBe('error');
      const shown = (await e.dispatch(TESTER, 'recon.show', { ref: reconOf(e, 'lib')!.items.find((i) => i.kind === 'fix')!.ref })).result as any;
      expect(shown.change).toContain('+int other_thing');
    } finally { e.store.close?.(); }
  });
  it('names the parts that live in other repositories and are not here', () => {
    const at = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-parts-'));
    fs.mkdirSync(path.join(at, 'extern/web'), { recursive: true }); fs.mkdirSync(path.join(at, 'extern/json')); fs.writeFileSync(path.join(at, 'extern/json/a.c'), '');
    fs.writeFileSync(path.join(at, '.gitmodules'), '[submodule "web"]\n\tpath = extern/web\n\turl = https://github.com/a/web.git\n[submodule "json"]\n\tpath = extern/json\n\turl = x\n[submodule "out"]\n\tpath = ../..\n');
    expect(partsNotThere({ name: 'x', path: at, origin: null }).map((p) => p.folder)).toEqual(['extern/web']);
    fs.rmSync(at, { recursive: true });
  });
  it('reads addresses and patches', () => {
    for (const u of ['https://github.com/a/b', 'https://github.com/a/b.git', 'git@github.com:a/b.git', 'ssh://git@github.com/a/b']) expect(repoOf(u)).toBe('a/b');
    for (const u of ['https://github.com.evil.com/a/b', 'https://gitlab.com/a/b', 'https://github.com/a', '', null]) expect(repoOf(u)).toBeNull();
    expect(placesIn('+++ b/tests/a.c\n@@ -1 +1 @@ int f(int a)\n+++ b/a.py\n@@ -1 +1 @@ def view(self):\n@@ -9 +9 @@ def view(self):')).toEqual([{ file: 'a.py', fn: 'view' }]);
  });
});
