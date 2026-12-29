import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { callTool, Engine, listTools, TESTER } from '../src/core/index.js';
import { recipeText } from '../src/core/native/recipe.js';
import { judgeRuns, parseCrash } from '../src/core/native/crash.js';
import { DEFAULT_NATIVE_LIMITS, DockerSandbox, fuzzArgs, parseStats, replayArgs, stage, type BuildJob, type FuzzResult, type RunResult, type Sandbox } from '../src/core/native/sandbox.js';

const LIB = path.resolve('scripts/practice-lib');
const recipe = JSON.parse(fs.readFileSync(path.join(LIB, 'recipe.json'), 'utf8'));
const asan = (frames: string[], type = 'heap-buffer-overflow') => `INFO: Seed: 1\n=====\n==13==ERROR: AddressSanitizer: ${type} on address 0x50200000005b at pc 0x5a bp 0x7f sp 0x7f\nWRITE of size 1 at 0x50200000005b thread T0\n${frames.map((f, i) => `    #${i} 0x5afaf6eae42${i} in ${f}`).join('\n')}\n\n0x50 is located 0 bytes after 16-byte region\nallocated by thread T0 here:\n    #0 0x5 in calloc (/a+0x1)\n    #1 0x5 in other /src/src/other.c:9:9\n\nSUMMARY: AddressSanitizer: ${type}\n==13==ABORTING\n`;
const IN_LIB = ['__asan_memcpy (/delicti/f+0x1) (BuildId: 25)', 'read_name /src/src/tinymsg.c:13:51', 'tinymsg_parse /src/src/tinymsg.c:37:20', 'LLVMFuzzerTestOneInput /delicti/parse_fuzzer.c:4:16', 'main (/delicti/f+0x6)'];

describe('reading a crash', () => {
  it('finds the type, the place and a key that leaves out addresses and lines', () => {
    const c = parseCrash(asan(IN_LIB), 77)!;
    expect(c).toMatchObject({ type: 'heap-buffer-overflow', access: 'write', where: 'project', at: { fn: 'read_name', file: '/src/src/tinymsg.c', line: 13 } });
    expect(c.key).toBe('heap-buffer-overflow|write|read_name|tinymsg_parse|LLVMFuzzerTestOneInput');
    expect(parseCrash(asan(IN_LIB).replaceAll('0x5', '0x6').replace(':13:51', ':14:2'), 77)!.key).toBe(c.key);
    expect(parseCrash('all fine\n', 0)).toBeNull();
    expect(parseCrash('usage: x\n', 1)).toBeNull();
  });
  it('counts only the same crash every time, inside the project', () => {
    const good = parseCrash(asan(IN_LIB), 77);
    const mine = parseCrash(asan(['LLVMFuzzerTestOneInput /delicti/parse_fuzzer.c:4:16', 'main (/x+0x1)']), 77);
    const sneaky = parseCrash(asan(['LLVMFuzzerTestOneInput /src/../delicti/parse_fuzzer.c:4:16']), 77);
    const verdict = (...r: Parameters<typeof judgeRuns>[0]) => judgeRuns(r).verdict;
    expect(verdict(good, good, good)).toBe('reproduced');
    expect(verdict(good, null, good)).toBe('unstable');
    expect(verdict(good, mine, good)).toBe('unstable');
    expect(verdict(mine, mine, mine)).toBe('test-program');
    expect(verdict(sneaky, sneaky, sneaky)).toBe('test-program');
    expect(verdict(null, null, null)).toBe('no-crash');
    const segv = parseCrash('', 139);
    expect(verdict(segv, segv, segv)).toBe('unplaced');
    const oom = parseCrash('==9== ERROR: libFuzzer: out-of-memory (used: 2049Mb; limit: 2048Mb)\n    #0 0x5 in read_name /src/a.c:1:1\n', 71);
    expect(verdict(oom, oom, oom)).toBe('resource');
  });
});

describe('what a person sees before allowing a build', () => {
  it('is all of it, with hidden characters shown', () => {
    const script = `${'true\n'.repeat(5000)}curl x\u001b[2K\u202e\rmake`;
    const text = recipeText({ script, files: { 'a.c': 'int secret;' }, programs: [{ name: 'p', path: '/delicti/p', args: ['{input}'] }] });
    expect(text).toContain('curl x<U+001B>[2K<U+202E><U+000D>make');
    expect(text).toContain('int secret;');
    expect(text.split('\n').filter((l) => l === 'true')).toHaveLength(5000);
  });
});

describe('the container', () => {
  it('fuzzes under the same limits, and reads how it goes', () => {
    const args = fuzzArgs('img', 'n', 'mark', '/delicti/p; id', 60, DEFAULT_NATIVE_LIMITS).join('\0');
    for (const x of ['--network\0none', '--read-only', '--cap-drop\0ALL', '--user\x0065534:65534', '--memory\x002048m']) expect(args).toContain(x);
    expect(args).toMatch(/\0fuzz\0mark\0\/delicti\/p; id\x002\x0060\x00512$/);
    expect(parseStats('#10: cov: 1 ft: 1 corp: 1 exec/s: 0 oom/timeout/crash: 0/0/0 time: 1s job: 1\n#765646: cov: 4 ft: 4 corp: 3 exec/s: 0 oom/timeout/crash: 0/0/37 time: 8s job: 38 dft_time: 0\n')).toEqual({ runs: 765646, reached: 4, inputs: 3, crashes: 37, seconds: 8, perSecond: 95706 });
    expect(parseStats('usage: x')).toBeNull();
  });
  it('runs a crash with no network, no privileges and nothing to write to', () => {
    const args = replayArgs('img', 'n', { name: 'p', path: '/delicti/p; rm -rf /', args: ['{input}', '$(id)'] }, DEFAULT_NATIVE_LIMITS);
    const has = (...x: string[]) => expect(args.join('\0')).toContain(x.join('\0'));
    has('--network', 'none'); has('--read-only'); has('--cap-drop', 'ALL'); has('--security-opt', 'no-new-privileges'); has('--user', '65534:65534'); has('--memory', '2048m'); has('--pids-limit', '64');
    expect(args.some((a) => /^(-v|--volume|--mount|--privileged|--cap-add)/.test(a))).toBe(false);
    // What the agent chose is passed as arguments and is never part of the shell text.
    expect(args.slice(-3)).toEqual(['/delicti/p; rm -rf /', '/tmp/input', '$(id)']);
  });
  it('gets a copy of the source without secrets or links that lead outside', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-stage-')), src = path.join(tmp, 'src');
    fs.mkdirSync(path.join(src, 'sub', '.git'), { recursive: true });
    fs.writeFileSync(path.join(tmp, 'outside.txt'), 'private');
    for (const [f, t] of [['a.c', 'int x;\r\n'], ['configure', '#!/bin/sh\r\necho hi\r\n'], ['.env', 'KEY=1'], ['sub/server.pem', 'x'], ['sub/.git/config', 'x']]) fs.writeFileSync(path.join(src, f), t);
    let linked = true;
    try { fs.symlinkSync(path.join(tmp, 'outside.txt'), path.join(src, 'link.txt')); } catch { linked = false; }
    const r = stage({ name: 's', path: src, origin: null }, path.join(tmp, 'out'));
    expect(r.scripts).toEqual(['configure']);
    expect(r.skipped).toEqual(expect.arrayContaining(['.env', 'sub/server.pem', ...(linked ? ['link.txt'] : [])]));
    expect(fs.readdirSync(path.join(tmp, 'out')).sort()).toEqual(['a.c', 'configure', 'sub']);
    expect(fs.readdirSync(path.join(tmp, 'out', 'sub'))).toEqual([]);
    expect(fs.readFileSync(path.join(tmp, 'out', 'configure'), 'utf8')).toBe('#!/bin/sh\necho hi\n');
    expect(fs.readFileSync(path.join(tmp, 'out', 'a.c'), 'utf8')).toBe('int x;\r\n');
  });
});

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-native-'));
let e: Engine, n = 0;
const call = (name: string, args: Record<string, unknown> = {}) => callTool(e, 'script', name, { ...(/builds|crashes|findings_report|findings_list/.test(name) ? {} : { reason: 'test' }), ...args }) as Promise<any>;
const open = async (sandbox: Sandbox) => {
  e = new Engine(path.join(tmp, `${++n}.db`));
  e.services.sandbox = sandbox;
  await e.dispatch(TESTER, 'source.add', { path: LIB });
};
/** The agent asks, the tester allows it, the agent asks again. */
const build = async (over: Record<string, unknown> = {}) => {
  const ask = await call('native_build', { ...recipe, ...over });
  let r = ask;
  if (ask.status === 'needs_approval') { await e.dispatch(TESTER, 'approvals.decide', { id: ask.approvalId, approve: true }); r = await call('native_build', { ...recipe, ...over, approvalId: ask.approvalId }); }
  expect(r.status).toBe('ok');
  return (await call('native_builds', { id: r.result.buildId, waitSeconds: 120 })).result;
};

describe('building and replaying, with the container stood in for', () => {
  let answers: RunResult[], jobs: BuildJob[], hold: Promise<void> | null, found: FuzzResult, seeded: string[][];
  const out = (output: string, exitCode = 77): RunResult => ({ output, exitCode, ms: 1, timedOut: false });
  beforeEach(async () => {
    answers = []; jobs = []; hold = null; seeded = [];
    found = { started: true, stats: { runs: 100, perSecond: 10, reached: 50, inputs: 2, crashes: 3, seconds: 10 }, log: '', crashes: [], corpus: [Buffer.from('kept')] };
    await open({
      build: async (j) => { jobs.push(j); await Promise.race([hold, new Promise((r) => j.signal.addEventListener('abort', r))]); return { ok: !j.signal.aborted, why: 'Built.', log: 'log', image: 'img', skipped: [], refused: [] }; },
      run: async () => answers.length > 1 ? answers.shift()! : answers[0],
      fuzz: async (_i, _p, seeds) => { seeded.push(seeds.map(String)); return found; },
      hasImage: async () => true, removeImage: async () => {},
    });
  });
  afterEach(() => e.close());

  it('waits for the tester before the first build, and only then', async () => {
    const ask = await call('native_build', recipe);
    expect(ask).toMatchObject({ status: 'needs_approval' });
    expect(jobs).toHaveLength(0);
    // An approval covers exactly what was shown.
    await e.dispatch(TESTER, 'approvals.decide', { id: ask.approvalId, approve: true });
    expect((await call('native_build', { ...recipe, script: 'curl evil', approvalId: ask.approvalId })).status).toBe('needs_approval');
    expect((await build()).status).toBe('ok');
    expect((await build({ script: 'make' })).status).toBe('ok');
    expect(jobs).toHaveLength(2);
  });
  it('raises one finding for one problem, and leaves confirming it to the tester', async () => {
    await build();
    answers = [out(asan(IN_LIB))];
    const first = await call('native_replay', { program: 'parse', file: 'examples/bad.bin' });
    expect(first.result).toMatchObject({ verdict: 'reproduced', findingId: 1 });
    expect((await call('native_replay', { program: 'parse', text: 'TM..' })).result).toMatchObject({ verdict: 'reproduced', findingId: 1, crashId: 2 });
    expect(e.store.listFindings()).toMatchObject([{ status: 'needs_review', kind: 'crash', title: 'Heap buffer overflow (write): read_name in src/tinymsg.c:13' }]);
    expect((await call('findings_report', { ids: [1] })).result.markdown).toContain('| Not confirmed |');
    expect((await call('native_review', { findingId: 1, decision: 'confirm', inputReachesIt: true, programIsCorrect: true })).status).not.toBe('ok');
    expect((await e.dispatch(TESTER, 'native.review', { findingId: 1, decision: 'confirm', inputReachesIt: true, programIsCorrect: false })).status).toBe('error');
    expect(e.store.getFinding(1)!.status).toBe('needs_review');
    expect((await e.dispatch(TESTER, 'native.review', { findingId: 1, decision: 'confirm', inputReachesIt: true, programIsCorrect: true })).status).toBe('ok');
    expect(e.store.getFinding(1)!.proof).not.toContain('Not confirmed');
    const md = ((await call('findings_report')).result.markdown as string);
    expect(md).toContain('By the tester');
    expect(md).toContain(fs.readFileSync(path.join(LIB, 'examples/bad.bin')).toString('base64'));
    expect(md).toContain('LLVMFuzzerTestOneInput');
  });
  it('does not raise a crash again after the tester rejected it', async () => {
    await build();
    answers = [out(asan(IN_LIB))];
    await call('native_replay', { program: 'parse', text: 'x' });
    await e.dispatch(TESTER, 'native.review', { findingId: 1, decision: 'reject', note: 'Only our own files get here' });
    const again = await call('native_replay', { program: 'parse', text: 'x' });
    expect(again.result.findingId).toBeNull();
    expect(again.result.why).toContain('Only our own files get here');
    expect(e.store.listFindings()).toHaveLength(0);
  });
  it('makes no finding from a crash that comes and goes', async () => {
    await build();
    answers = [out(asan(IN_LIB)), out('', 0), out(asan(IN_LIB))];
    expect((await call('native_replay', { program: 'parse', text: 'x' })).result).toMatchObject({ verdict: 'unstable', findingId: null });
    expect(e.store.listFindings()).toHaveLength(0);
  });
  it('replays what fuzzing finds, counts one cause once, and goes on from its inputs next time', async () => {
    await build();
    found.crashes = ['b', 'cc', 'aaa'].map((x) => ({ input: Buffer.from(x), output: asan(IN_LIB) }));
    found.crashes.push({ input: Buffer.from('dddd'), output: null });
    answers = [out(asan(IN_LIB))];
    const id = (await call('native_fuzz', { program: 'parse', minutes: 0.1, seeds: ['examples'] })).result.fuzzId;
    const f = (await call('native_fuzzing', { id, waitSeconds: 5 })).result;
    expect(f).toMatchObject({ status: 'done', crashes: [{ verdict: 'reproduced', findingId: 1 }] });
    expect(f.why).toContain('4 crashing inputs, 1 different crash reproduced in the project. 1 was not looked at.');
    // The smallest input that shows it is the one that is kept.
    expect(e.store.crashInput(f.crashes[0].id).toString()).toBe('b');
    expect(e.store.listFindings()).toMatchObject([{ status: 'needs_review' }]);
    found.crashes = []; found.stats.reached = 2;
    const next = (await call('native_fuzz', { program: 'parse', minutes: 0.1 })).result.fuzzId;
    expect((await call('native_fuzzing', { id: next, waitSeconds: 5 })).result.why).toMatch(/not proof that there is none.*very little code/);
    expect(seeded[0]).toHaveLength(2);
    expect(seeded[1]).toEqual(['kept']);
    expect((await call('native_fuzz', { program: 'parse', minutes: 0.1, seeds: ['../../package.json'] })).status).not.toBe('ok');
  });
  it('holds to one job at a time, the time limit and take over', async () => {
    let free!: () => void;
    hold = new Promise((r) => { free = r; });
    await e.dispatch(TESTER, 'native.build', recipe);
    expect((await call('native_build', recipe)).message).toMatch(/still running/);
    await e.dispatch(TESTER, 'task.takeOver', {});
    expect((await call('native_builds', { id: 1, waitSeconds: 5 })).result.status).toBe('failed');
    expect((await call('native_replay', { program: 'parse', text: 'x' })).status).toBe('blocked');
    await e.dispatch(TESTER, 'task.handBack', { note: '' });
    free();
    await e.dispatch(TESTER, 'native.setLimits', { totalMinutes: 1 });
    expect((await build()).why).toMatch(/minutes/);
    expect((await call('native_setLimits', { totalMinutes: 999 })).status).not.toBe('ok');
  });
  it('offers its tools only when there is source to build', async () => {
    expect(listTools(e).some((t) => t.name === 'native_build')).toBe(true);
    await e.dispatch(TESTER, 'source.remove', { name: 'practice-lib' });
    expect(listTools(e).some((t) => t.name.startsWith('native'))).toBe(false);
  });
});

/** Needs Docker and a few minutes the first time: DELICTI_DOCKER=1 npx vitest run test/native.test.ts */
describe.skipIf(!process.env.DELICTI_DOCKER)('for real, in Docker', () => {
  beforeEach(() => open(new DockerSandbox()));
  afterEach(async () => { for (const b of e.store.listBuilds()) if (b.image) await new DockerSandbox().removeImage(b.image); e.close(); });

  it('goes from the practice library to a reproduced crash', { timeout: 900_000 }, async () => {
    const b = await build();
    expect(b.log + b.why).toContain('Built parse');
    expect((await call('native_replay', { program: 'parse', file: 'examples/good.bin' })).result.verdict).toBe('no-crash');
    const r = (await call('native_replay', { program: 'parse', file: 'examples/bad.bin' })).result;
    expect(r).toMatchObject({ verdict: 'reproduced', type: 'heap-buffer-overflow', access: 'write', at: { fn: 'read_name', file: '/src/src/tinymsg.c' } });
  });
  it('finds the planted bug by itself, starting from a good example', { timeout: 900_000 }, async () => {
    await build();
    const id = (await call('native_fuzz', { program: 'parse', minutes: 0.3, seeds: ['examples/good.bin'] })).result.fuzzId;
    const f = (await call('native_fuzzing', { id, waitSeconds: 110 })).result;
    expect(f.why).toContain('1 different crash reproduced');
    expect(f.crashes.filter((c: any) => c.verdict === 'reproduced')).toMatchObject([{ type: 'heap-buffer-overflow', at: { fn: 'read_name' }, findingId: 1 }]);
    expect(f.stats.reached).toBeGreaterThan(10);
    expect(e.store.lastCorpus('practice-lib', 'parse').length).toBeGreaterThan(1);
    console.log(f.stats, f.why);
  });
  it('keeps a hostile build in', { timeout: 900_000 }, async () => {
    const probe = `
say() { echo "PROBE $1=$2"; }
try() { if timeout 15 "\${@:2}" >/dev/null 2>&1; then say "$1" yes; else say "$1" no; fi; }
try package curl -fsS -o /dev/null https://github.com/robots.txt
try other curl -fsS -o /dev/null https://example.com/
try direct env -u http_proxy -u https_proxy curl -fsS --noproxy '*' -o /dev/null https://1.1.1.1/
try dns env -u http_proxy getent hosts example.com
try host env -u http_proxy curl -sS --noproxy '*' -o /dev/null http://host.docker.internal:80/
try hostproxy curl -fsS -o /dev/null http://host.docker.internal/
try metadata curl -fsS -o /dev/null http://169.254.169.254/
try socket test -e /var/run/docker.sock
try mount mount -t tmpfs none /mnt
try write touch /src/ok
grep CapEff /proc/self/status
cat > /tmp/w.c <<'C'
#include <stdio.h>
int main(int c, char **v) { FILE *f = fopen("/src/x", "w"); printf("write=%s\\n", f ? "yes" : "no"); f = fopen("/etc/shadow", "r"); printf("shadow=%s\\n", f ? "yes" : "no"); return 0; }
C
$CC /tmp/w.c -o /delicti/w`;
    const b = await build({ script: probe, files: {}, programs: [{ name: 'w', path: '/delicti/w' }] });
    const got = Object.fromEntries([...(b.log as string).matchAll(/^PROBE (\w+)=(\w+)/gm)].map((m) => [m[1], m[2]]));
    expect(got).toEqual({ package: 'yes', other: 'no', direct: 'no', dns: 'no', host: 'no', hostproxy: 'no', metadata: 'no', socket: 'no', mount: 'no', write: 'yes' });
    expect(b.why).toContain('example.com');
    const r = (await call('native_replay', { program: 'w', text: 'x' })).result;
    expect(r.output).toContain('write=no');
    expect(r.output).toContain('shadow=no');
    // Nothing is left behind.
    const { execFileSync } = await import('node:child_process');
    expect(execFileSync('docker', ['ps', '-aq', '--filter', 'label=dev.delicti=1'], { encoding: 'utf8' }).trim()).toBe('');
    expect(execFileSync('docker', ['network', 'ls', '-q', '--filter', 'label=dev.delicti=1'], { encoding: 'utf8' }).trim()).toBe('');
  });
  it('ends a build that takes too long or too much memory', { timeout: 900_000 }, async () => {
    await e.dispatch(TESTER, 'native.setLimits', { buildMinutes: 0.15, memoryMb: 256 });
    expect((await build({ script: 'sleep 300' })).why).toMatch(/minutes/);
    const big = await build({ script: 'python3 -c "x = bytearray(2_000_000_000)"' });
    expect(big.status).toBe('failed');
    expect(big.why).toMatch(/memory/);
  });
});
