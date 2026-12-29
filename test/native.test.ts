import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { callTool, Engine, listTools, TESTER } from '../src/core/index.js';
import { viewLeads } from '../src/core/leads.js';
import { unfinishedWork } from '../src/core/coverage.js';
import { memoryOf } from '../src/core/memory.js';
import { recipeText } from '../src/core/native/recipe.js';
import { Copies, original, shiftsOf, type Altered } from '../src/core/native/copies.js';
import { severityOf } from '../src/core/severity.js';
import { judgeRuns, parseCrash } from '../src/core/native/crash.js';
import { DEFAULT_NATIVE_LIMITS, DockerSandbox, fuzzArgs, parseReached, parseStats, reachArgs, replayArgs, type Reached, stage, type BuildJob, type FuzzResult, type Measured, measureArgs, parseMeasure, type RunResult, type Sandbox } from '../src/core/native/sandbox.js';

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
    // Two exceptions that end in the same place are two problems, and the same one with other numbers is one.
    const abort = (what: string) => parseCrash(`12:01 [fatal] caught exception, what: ${what}\n${asan(['raise signal/../sysdeps/posix/raise.c:26:13', 'app::start() /src/src/app.cpp'], 'ABRT').replace('WRITE of size 1 at 0x50200000005b thread T0\n', '')}`, 77)!;
    expect(abort('bad cast 7')).toMatchObject({ where: 'project', said: 'bad cast 7', at: { fn: 'app::start()' }, trace: expect.stringContaining('what: bad cast 7') });
    expect(abort('bad cast 7').key).toBe(abort('bad cast 12').key);
    expect(abort('bad cast 7').key).not.toBe(abort('length_error').key);
    // Without a line the file still says where it is, and the next frame is not taken for it.
    expect(parseCrash(asan(IN_LIB).replace('tinymsg.c:13:51', 'tinymsg.c'), 77)).toMatchObject({ key: c.key, at: { fn: 'read_name', file: '/src/src/tinymsg.c', line: null } });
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

describe('a crash with nothing of the project in the trace', () => {
  const inXml = (...f: string[]) => parseCrash(asan([...f.map((x) => `${x} (/lib/x86_64-linux-gnu/libxerces-c-3.2.so+0x12) (BuildId: 25)`)], 'stack-overflow'), 77)!;
  it('counts when a library the project uses falls over, but not the C runtime', () => {
    const c = inXml('operator new(unsigned long)', 'x::Model::build(x::Node*, unsigned int&)', 'x::Model::build(x::Node*, unsigned int&)');
    expect(c).toMatchObject({ at: null, where: 'unknown', inLibrary: { fn: 'x::Model::build(x::Node*, unsigned int&)', lib: 'libxerces-c-3.2.so' } });
    expect(judgeRuns([c, c, c])).toMatchObject({ verdict: 'reproduced', why: expect.stringContaining('inside the library libxerces-c-3.2.so, in x::Model::build') });
    const libc = parseCrash(asan(['strlen (/lib/x86_64-linux-gnu/libc.so.6+0x12)', 'main (/x+0x1)']), 77)!;
    expect(judgeRuns([libc, libc, libc]).verdict).toBe('unplaced');
  });
  it('is the same problem wherever endless recursion ran out of stack', () => {
    const many = Array.from({ length: 5 }, () => 'x::build(int)');
    expect(inXml('x::alloc(int)', ...many).key).toBe(inXml('x::other(int)', 'x::alloc(int)', ...many).key);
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

describe('changed copies', () => {
  const src = fs.readFileSync(path.join(LIB, 'src/tinymsg.c'), 'utf8').replace(/\r/g, '').split('\n');
  const sums = (files: Record<string, string>) => Object.entries(files).map(([f, t]) => `${createHash('sha256').update(t).digest('hex')}  ./${f}`).join('\n');
  const match = (files: Record<string, string>) => { const c = new Copies(LIB), names = c.changed(sums(files)); return { names, got: c.match(new Map(names.map((f) => [f, Buffer.from(files[f])]))) }; };
  it('knows a changed copy, a file changed in place and a file that is neither', () => {
    const fixed = [...src.slice(0, 10), '  if (len > 15) return -1;', '  /* checked */', ...src.slice(10)].join('\n');
    const { names, got } = match({ 'src/tinymsg.c': fixed, 'out/fixed.c': fixed, 'out/gen.c': 'int made(void) { return 4; }\nint other(void) { return 5; }\n', 'src/tinymsg.h': fs.readFileSync(path.join(LIB, 'src/tinymsg.h'), 'utf8') });
    expect(names).toEqual(['src/tinymsg.c', 'out/fixed.c', 'out/gen.c']);
    expect(Object.keys(got)).toEqual(['/src/src/tinymsg.c', '/src/out/fixed.c']);
    expect(got['/src/out/fixed.c']).toEqual({ of: 'src/tinymsg.c', shifts: [[1, 0], [13, -2]] });
    expect(original(got, { fn: 'f', file: '/src/out/fixed.c', line: 20 })).toEqual({ fn: 'f', file: '/src/src/tinymsg.c', line: 18, copy: 'out/fixed.c' });
    expect(original(got, { fn: 'f', file: '/src/src/tinymsg.h', line: 20 })).toEqual({ fn: 'f', file: '/src/src/tinymsg.h', line: 20 });
  });
  it('does not take several files joined into one for a copy', () => {
    const joined = [...src, ...Array.from({ length: 200 }, (_, i) => `int function_number_${i}(void);`)].join('\n');
    expect(match({ 'out/all.c': joined }).got).toEqual({});
    expect(shiftsOf(['a line', 'b line', 'c line', 'd line'], ['a line', 'c line', 'd line'])).toEqual([[1, 0], [2, 1]]);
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
  it('reads which functions ran, for the project only', () => {
    const got = parseReached('COVERED_FUNC: hits: 2 edges: 1/1 LLVMFuzzerTestOneInput /delicti/p.c:2\n  UNCOVERED_PC: /src/src/t.c:9\nCOVERED_FUNC: hits: 2 edges: 1/3 ns::T::parse(int, char const*) /src/src/t.cc:23:4\n  UNCOVERED_PC: /src/src/t.cc:26:2\n  UNCOVERED_PC: /src/src/t.cc:24\n  UNCOVERED_PC: /src/src/t.cc:24\n  UNCOVERED_PC: /src/src/t.cc:0\n  UNCOVERED_PC: /src/src/other.h:7\nUNCOVERED_FUNC: hits: 0 edges: 0/5 idle /src/src/t.c:40\nCOVERED_FUNC: hits: 1 edges: 1/1 sneaky /src/../delicti/p.c:1\n');
    expect(got).toEqual([{ fn: 'ns::T::parse(int, char const*)', file: '/src/src/t.cc', line: 23, covered: 1, total: 3, unreached: [24, 26] }, { fn: 'idle', file: '/src/src/t.c', line: 40, covered: 0, total: 5, unreached: [] }]);
  });
  it('runs a crash with no network, no privileges and nothing to write to', () => {
    const args = replayArgs('img', 'n', { name: 'p', path: '/delicti/p; rm -rf /', args: ['{input}', '$(id)'] }, DEFAULT_NATIVE_LIMITS);
    const has = (...x: string[]) => expect(args.join('\0')).toContain(x.join('\0'));
    has('--network', 'none'); has('--read-only'); has('--cap-drop', 'ALL'); has('--security-opt', 'no-new-privileges'); has('--user', '65534:65534'); has('--memory', '2048m'); has('--pids-limit', '64');
    expect(args.some((a) => /^(-v|--volume|--mount|--privileged|--cap-add)/.test(a))).toBe(false);
    // What the agent chose is passed as arguments and is never part of the shell text.
    expect(args.slice(-3)).toEqual(['/delicti/p; rm -rf /', '/tmp/input', '$(id)']);
    const reach = reachArgs('img', 'n', { name: 'p', path: '/delicti/p; id', args: ['{input}'] }, DEFAULT_NATIVE_LIMITS);
    expect(reach.slice(0, reach.indexOf('img'))).toEqual(args.slice(0, args.indexOf('img')));
    expect(reach.slice(-2)).toEqual(['reach', '/delicti/p; id']);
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
const call = (name: string, args: Record<string, unknown> = {}) => callTool(e, 'script', name, { ...(/builds|crashes|findings_report|findings_list|research_(map|show|guide)/.test(name) ? {} : { reason: 'test' }), ...args }) as Promise<any>;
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
  let altered: Altered, one: Reached[] | null, answers: RunResult[], jobs: BuildJob[], hold: Promise<void> | null, found: FuzzResult, seeded: string[][], costs: (i: Buffer) => Measured;
  const out = (output: string, exitCode = 77): RunResult => ({ output, exitCode, ms: 1, timedOut: false });
  beforeEach(async () => {
    altered = {}; one = null; costs = () => ({ seconds: 0.1, peakMb: 40, exitCode: 0, timedOut: false, output: '' }); answers = []; jobs = []; hold = null; seeded = [];
    found = { started: true, stats: { runs: 100, perSecond: 10, reached: 50, inputs: 2, crashes: 3, seconds: 10 }, log: '', crashes: [], corpus: [Buffer.from('kept')], reached: null };
    await open({
      build: async (j) => { jobs.push(j); await Promise.race([hold, new Promise((r) => j.signal.addEventListener('abort', r))]); return { ok: !j.signal.aborted, why: 'Built.', log: 'log', image: 'img', skipped: [], refused: [], altered }; },
      reach: async () => one,
      measure: async (_i, _p, input) => costs(input),
      run: async () => answers.length > 1 ? answers.shift()! : answers[0],
      fuzz: async (_i, _p, seeds) => { seeded.push(seeds.map(String)); return found; },
      hasImage: async () => true, removeImage: async () => {},
      script: async (_i, script, files, seconds) => ({ exitCode: 0, output: `${script} ${files.map((f) => `${f.name}=${f.data}`).join()} ${seconds}`, ms: 5, timedOut: false, files: [{ name: 'bad.bin', data: Buffer.from('BAD') }] }),
    });
  });
  afterEach(() => e.close());

  it('runs a script of the agent only in what was built, and makes no finding of it', async () => {
    expect(await call('native_script', { script: 'echo hi' })).toMatchObject({ status: 'error', message: expect.stringMatching(/no working build/) });
    await build();
    const r = await call('native_script', { script: 'echo hi', files: [{ name: 'a.bin', base64: Buffer.from('A').toString('base64') }] });
    expect(r.result).toMatchObject({ exitCode: 0, output: 'echo hi a.bin=A 60', files: [{ name: 'bad.bin', base64: Buffer.from('BAD').toString('base64') }] });
    for (const name of ['../x', '.script', 'a b']) expect((await call('native_script', { script: 'x', files: [{ name, base64: '' }] })).status).toBe('error');
    expect(e.store.listFindings()).toEqual([]);
  });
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
  it('records a small input that uses up its time or memory, next to an ordinary one', async () => {
    await build();
    const b = (s: string) => Buffer.from(s).toString('base64'), ask = (...i: string[]) => call('native_measure', { program: 'parse', inputs: i.map((x) => ({ name: x, base64: b(x) })) });
    expect((await ask('plain', 'other')).result.inputs.map((x: any) => x.usedUp)).toEqual([null, null]);
    expect(e.store.listFindings()).toHaveLength(0);
    costs = (i) => (String(i) === 'bomb' ? { seconds: 3, peakMb: 2000, exitCode: -9, timedOut: false, output: '' } : String(i) === 'slow' ? { seconds: 20, peakMb: 40, exitCode: -9, timedOut: true, output: '' } : { seconds: 0.1, peakMb: 40, exitCode: 0, timedOut: false, output: '' });
    const r = (await ask('plain', 'bomb', 'slow')).result;
    expect(r.inputs.map((x: any) => x.usedUp)).toEqual([null, 'memory', 'time']);
    expect(e.store.listFindings().map((f) => [f.kind, f.status])).toEqual([['crash', 'needs_review'], ['crash', 'needs_review']]);
    await ask('plain', 'bomb');
    expect(e.store.listFindings()).toHaveLength(2);
    // Another input that is slow is another problem, until somebody says it is the same.
    costs = (i) => ({ seconds: /slow/.test(String(i)) ? 20 : 0.1, peakMb: 40, exitCode: 0, timedOut: /slow/.test(String(i)), output: '' });
    await ask('plain', 'slow'); expect(e.store.listFindings()).toHaveLength(2);
    await ask('plain', 'slow too'); expect(e.store.listFindings()).toHaveLength(3);
    costs = (i) => (/bomb|slow/.test(String(i)) ? { seconds: 20, peakMb: 40, exitCode: -9, timedOut: true, output: '' } : { seconds: 0.1, peakMb: 40, exitCode: 0, timedOut: false, output: '' });
    // Without an ordinary input to compare with, nothing is shown.
    expect((await ask('bomb', 'slow')).result.note).toContain('nothing was recorded');
    expect((await call('findings_report')).result.markdown).toContain('Small input uses up the memory');
    await e.dispatch(TESTER, 'native.review', { findingId: 1, decision: 'confirm', inputReachesIt: true, programIsCorrect: true });
    expect(e.store.getFinding(1)!.status).toBe('confirmed');
  });
  it('believes only the line of its own watcher', () => {
    expect(parseMeasure('aa 9.0 1 0 0\nbb 1.250 204800 -9 1\n', 'bb')).toEqual({ seconds: 1.25, peakMb: 200, exitCode: -9, timedOut: true });
    expect(parseMeasure('bb is fine\n', 'bb')).toBeNull();
    expect(measureArgs('img', 'n', 'mark', { name: 'p', path: '/delicti/p', args: ['{input}'] }, DEFAULT_NATIVE_LIMITS).slice(-4)).toEqual(['mark', '20', '/delicti/p', '/tmp/input']);
  });
  it('starts fuzzing from files that are not in the source', async () => {
    await build();
    await call('native_fuzz', { program: 'parse', minutes: 0.1, seeds: ['examples/good.bin'], inputs: [Buffer.from('mine').toString('base64')] });
    await new Promise((r) => setTimeout(r, 50));
    expect(seeded[0]).toContain('mine'); expect(seeded[0]).toHaveLength(2);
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
  it('records what a script shows only when it comes out every time and not in the control run', async () => {
    let n = 0, say: (control: boolean, n: number) => string = (control) => (control ? 'refused' : 'read the diary');
    e.services.sandbox = { ...e.services.sandbox!, script: async (_i, script) => ({ exitCode: 0, output: say(script.startsWith('export DELICTI_CONTROL=1\n'), ++n), ms: 5, timedOut: false, files: [] }) };
    await build();
    const shows = { title: 'A guest reads the diary of the owner', text: 'read the diary', why: 'diary.c:12 does not ask who is reading.' }, go = (o = {}) => call('native_script', { script: './poc', shows: { ...shows, ...o } });
    say = (_c, k) => (k === 3 ? 'nothing' : 'read the diary');
    expect((await go()).result).toMatchObject({ findingId: null, recorded: expect.stringContaining('not in run 3') });
    say = () => 'read the diary';
    expect((await go()).result.recorded).toMatch(/also came out in the control run/);
    say = (c) => (c ? '' : 'read the diary');
    expect((await go()).result.recorded).toMatch(/printed nothing/);
    expect(e.store.listFindings()).toEqual([]);
    say = (c) => (c ? 'refused' : 'read the diary');
    const id = (await go()).result.findingId;
    // The same one again is the same finding.
    expect((await go({ title: 'A guest reads the diary, of the owner' })).result.findingId).toBe(id);
    expect(e.store.getFinding(id)).toMatchObject({ kind: 'shown', status: 'needs_review', proof: expect.stringMatching(/3 of 3 clean runs, and not in a control run.*Not confirmed/) });
    // An agent cannot confirm it.
    expect((await call('native_review', { findingId: id, decision: 'confirm', inputReachesIt: true, programIsCorrect: true })).status).not.toBe('ok');
    expect(e.store.getFinding(id)!.status).toBe('needs_review');
    await e.dispatch(TESTER, 'native.review', { findingId: id, decision: 'confirm', inputReachesIt: true, programIsCorrect: true });
    expect(e.store.getFinding(id)).toMatchObject({ status: 'confirmed', proof: expect.not.stringContaining('Not confirmed') });
    const md = (await call('findings_report', {})).result;
    expect(JSON.stringify(md)).toMatch(/By the tester.*\.\/poc.*What the control printed.*refused.*Build 1/s);
    const other = (await go({ title: 'Something else that is wrong' })).result.findingId;
    await e.dispatch(TESTER, 'native.review', { findingId: other, decision: 'reject', note: 'That is how it is meant.' });
    expect(e.store.getFinding(other)).toBeNull();
    expect(await go({ title: 'Something else that is wrong' })).toMatchObject({ status: 'blocked', message: expect.stringContaining('That is how it is meant.') });
  });
  it('leaves a place free next to fuzzing, and keeps what a stopped run found', async () => {
    await build();
    e.services.sandbox = { ...e.services.sandbox!, fuzz: async (_i, _p, _s, _t, _l, signal, _o, _w, end) => { await new Promise((r) => { signal.addEventListener('abort', r); end!.addEventListener('abort', r); }); return found; } };
    await e.dispatch(TESTER, 'native.setLimits', { parallel: 2 });
    for (let i = 0; i < 2; i++) await call('native_fuzz', { program: 'parse', minutes: 1 });
    expect(e.jobList).toEqual({ running: ['fuzzing 1'], waiting: ['fuzzing 2'] });
    expect((await call('native_script', { script: 'x' })).status).toBe('ok');
    await call('native_stop', { fuzzId: 1 });
    expect((await call('native_fuzzing', { id: 1, waitSeconds: 5 })).result).toMatchObject({ status: 'done', why: expect.stringContaining('It was stopped early.'), stats: { runs: 100 } });
    expect(e.jobList.running).toEqual(['fuzzing 2']);
    await call('native_stop', { fuzzId: 2 });
    expect((await call('native_fuzzing', { id: 2, waitSeconds: 5 })).result.status).toBe('done');
  });
  it('holds to so many jobs at a time, the time limit and take over', async () => {
    let free!: () => void;
    hold = new Promise((r) => { free = r; });
    await e.dispatch(TESTER, 'native.setLimits', { parallel: 2 });
    for (let i = 0; i < 3; i++) await e.dispatch(TESTER, 'native.build', recipe);
    expect([jobs.length, e.queued]).toEqual([2, 1]);
    // What is running counts against the time that is left, before it ends.
    await e.dispatch(TESTER, 'native.setLimits', { totalMinutes: 50 });
    expect((await e.dispatch(TESTER, 'native.build', recipe)).status).toBe('ok');
    expect((await call('native_builds', { id: 4, waitSeconds: 5 })).result).toMatchObject({ status: 'failed', why: expect.stringContaining('5 of the 50') });
    await e.dispatch(TESTER, 'task.takeOver', {});
    for (const id of [1, 2, 3]) expect((await call('native_builds', { id, waitSeconds: 5 })).result.status).toBe('failed');
    expect(jobs).toHaveLength(2);
    expect((await call('native_replay', { program: 'parse', text: 'x' })).status).toBe('blocked');
    await e.dispatch(TESTER, 'task.handBack', { note: '' });
    free();
    await e.dispatch(TESTER, 'native.setLimits', { totalMinutes: 1 });
    expect((await build()).why).toMatch(/minutes/);
    expect((await call('native_setLimits', { totalMinutes: 999 })).status).not.toBe('ok');
  });
  it('stops one job and leaves the others', async () => {
    hold = new Promise(() => {});
    for (let i = 0; i < 2; i++) await e.dispatch(TESTER, 'native.build', recipe);
    expect((await call('native_stop', { buildId: 1 })).status).toBe('ok');
    expect((await call('native_builds', { id: 1, waitSeconds: 5 })).result.status).toBe('failed');
    expect((await call('native_builds', { id: 2 })).result.status).toBe('running');
    expect((await call('native_stop', { buildId: 1 })).message).toBe('Build 1 is not running.');
    expect((await call('native_stop', { buildId: 2, fuzzId: 2 })).status).toBe('error');
    expect((await e.dispatch(TESTER, 'native.limits')).result).toMatchObject({ totalMinutes: 120, lookUpOnline: true });
  });
  const reached = (covered: number, unreached: number[]) => [{ fn: 'read_name', file: '/src/src/tinymsg.c', line: 8, covered, total: 10, unreached }, { fn: 'read_note', file: '/src/src/tinymsg.c', line: 16, covered: 0, total: 8, unreached: [] }];
  const fuzz = async (leadId?: number) => { const id = (await call('native_fuzz', { program: 'parse', minutes: 0.1, ...(leadId ? { leadId } : {}) })).result.fuzzId; return (await call('native_fuzzing', { id, waitSeconds: 5 })).result; };
  const map = async () => (await call('research_map')).result;

  it('keeps every round on an area, through a dead end and back', async () => {
    await build();
    expect(unfinishedWork(e)).toBeNull();
    const id = (await call('research_add', { title: 'Name length', file: 'src\\tinymsg.c', function: 'read_name', reach: 'tinymsg_parse', priority: 'high' })).result.id;
    expect((await map()).areas).toMatchObject([{ id, file: 'src/tinymsg.c', state: 'not started' }]);
    const onMap = async () => (await e.dispatch(TESTER, 'leads.graph')).result as any;
    expect((await onMap()).leads).toMatchObject([{ id, status: 'idea', area: { file: 'src/tinymsg.c', state: 'not started', rounds: 0 } }]);
    expect(unfinishedWork(e)!.short).toEqual(['1 code area not started', 'past problems not looked up']);
    await e.dispatch(TESTER, 'recon.setOnline', { on: false });
    await call('recon_run', {});
    expect(unfinishedWork(e)!.short).toEqual(['1 code area not started']);
    expect((await call('research_end', { id, learned: 'x', untried: 'x' })).status).toBe('blocked');
    await call('research_dig', { id, question: 'Is the length checked?' });
    expect((await onMap()).leads[0].status).toBe('active');
    expect((await call('research_dig', { id, question: 'Another?' })).message).toContain('Is the length checked?');
    found.reached = reached(3, [11, 12]);
    const f = await fuzz(id);
    expect(f.area).toMatchObject({ id, function: 'read_name', reached: { covered: 3, total: 10, unreached: [11, 12] } });
    expect(f.functions).toMatchObject({ ran: 1, total: 2, never: ['read_note (src/tinymsg.c:16)'] });
    expect((await call('research_end', { id, learned: 'Never got past the length check.', untried: 'Long names', read: ['src/nope.c'] })).status).toBe('error');
    const end = await call('research_end', { id, learned: 'Never got past the length check.', untried: 'Long names', read: ['src/tinymsg.c:8-14'], close: true });
    expect(end.result).toMatchObject({ state: 'closed', ran: { fuzzRuns: 1 } });
    // What ran decides, not what was said: it was tested, and barely reached.
    expect(viewLeads(e.store).find((l) => l.id === id)!.status).toBe('dead_end');
    expect((await onMap()).leads[0]).toMatchObject({ status: 'dead_end', area: { state: 'closed', reached: { covered: 3, total: 10 }, again: true } });
    expect(end.result.again[0]).toContain('only 3 of 10 parts of read_name were reached. Not reached: lines 11, 12');
    expect(unfinishedWork(e)).toBeNull();
    expect((await call('leads_stop', { id, why: 'x' })).status).toBe('blocked');

    const again = await call('research_dig', { id, question: 'With a long name?' });
    expect(again.result).toMatchObject({ round: 2, before: [{ learned: 'Never got past the length check.', untried: 'Long names' }] });
    found.reached = reached(9, [11]);
    answers = [out(asan(IN_LIB))];
    await fuzz(id);
    await call('native_replay', { program: 'parse', text: 'x', leadId: id });
    const v = (await call('research_show', { id })).result;
    expect(v.rounds).toMatchObject([
      { n: 1, closed: true, learned: 'Never got past the length check.', read: ['src/tinymsg.c:8-14'], fuzzing: [{ program: 'parse' }], crashes: [], replays: 0 },
      { n: 2, ended: null, question: 'With a long name?', fuzzing: [{ program: 'parse' }], crashes: [{ verdict: 'reproduced', findingId: 1 }], replays: 1 }]);
    expect(v.area).toMatchObject({ state: 'working', reached: { covered: 9 }, findings: [{ id: 1, status: 'needs_review' }] });
    expect(memoryOf(e)).toContain('Round 2 asks: With a long name?');
    expect((await call('findings_report')).result.markdown).toMatch(/Which code was researched[^]*\| Name length \| `src\/tinymsg.c:read_name` \| 2 \| .*9 of 10 parts \| Not finished, finding 1/);
  });
  it('branches, and opens a round by itself when something runs without one', async () => {
    await build();
    const a = (await call('research_add', { title: 'Name', file: 'src/tinymsg.c', function: 'read_name' })).result.id;
    const b = (await call('research_add', { title: 'Note', function: 'read_note', fromId: a })).result;
    expect(b).toMatchObject({ file: 'src/tinymsg.c', function: 'read_note' });
    const same = (await call('research_add', { title: 'Name again', fromId: a })).result;
    expect(same.samePlace).toEqual([a]);
    found.reached = reached(5, [11]);
    await fuzz(b.id);
    expect((await map()).areas.find((x: any) => x.id === b.id)).toMatchObject({ parentId: a, state: 'working', open: { question: 'test' }, reached: { covered: 0 } });
    expect((await call('research_add', { title: 'x', file: 'src/tinymsg.c', function: 'no_such' })).status).toBe('error');
    expect((await call('research_add', { title: 'x', file: '../../package.json' })).status).toBe('error');
    expect((await e.dispatch(TESTER, 'leads.stop', { id: b.id, why: 'Not reachable' })).status).toBe('ok');
    expect((await call('research_show', { id: b.id })).result.rounds).toMatchObject([{ closed: true, learned: 'Not reachable' }]);
  });
  it('puts a crash found without an area on the map, and lists files nobody looked at', async () => {
    await build();
    expect((await map()).files.notLookedAt).toEqual([{ source: 'practice-lib', file: 'src/tinymsg.c' }]);
    expect((await call('research_looked', { paths: ['src'], note: 'just a try' })).result).toEqual({ left: 0, total: 1 });
    answers = [out(asan(IN_LIB))];
    await call('native_replay', { program: 'parse', text: 'x' });
    expect((await map()).areas).toMatchObject([{ file: 'src/tinymsg.c', fn: 'read_name', state: 'not started', findings: [{ id: 1 }] }]);
  });
  const DEEPER = [IN_LIB[0], 'read_note /src/src/tinymsg.c:20:3', ...IN_LIB.slice(2)];
  const know = (id: number) => call('findings_setOpinion', { id, known: { state: 'not-found', where: 'the changelog' } });

  it('counts a changed copy as the original, until the crash is seen in the code as it is', async () => {
    altered = { '/src/out/fixed.c': { of: 'src/tinymsg.c', shifts: [[1, 0], [10, -2]] } };
    expect((await build()).why).toContain('out/fixed.c is a changed copy of src/tinymsg.c');
    const id = (await call('research_add', { title: 'Name', file: 'src/tinymsg.c', function: 'read_name' })).result.id;
    found.reached = reached(6, [13, 14]).map((f) => ({ ...f, file: '/src/out/fixed.c' }));
    expect((await fuzz(id)).area.reached).toEqual({ covered: 6, total: 10, unreached: [11, 12], copy: true });
    answers = [out(asan(IN_LIB).replaceAll('/src/src/tinymsg.c:13', '/src/out/fixed.c:15'))];
    await call('native_replay', { program: 'parse', text: 'x' });
    expect(e.store.getFinding(1)).toMatchObject({ title: 'Heap buffer overflow (write): read_name in src/tinymsg.c:13', proof: expect.stringContaining('out/fixed.c, which the build changed'), evidence: { changedCopy: 'out/fixed.c' } });
    answers = [out(asan(IN_LIB))];
    await know(1);
    await call('native_replay', { program: 'parse', text: 'y' });
    expect(e.store.getFinding(1)!.proof).not.toContain('out/fixed.c');
    expect(e.store.getFinding(1)!.evidence).toMatchObject({ crashId: 2, agent: { known: { state: 'not-found' } } });
    expect(e.store.getFinding(1)!.evidence).not.toHaveProperty('changedCopy');
  });
  it('does not say a function was never reached when an input that crashed was in it, and measures the ones that do not crash', async () => {
    await build();
    const id = (await call('research_add', { title: 'Name', file: 'src/tinymsg.c', function: 'read_name' })).result.id, note = (await call('research_add', { title: 'Note', file: 'src/tinymsg.c', function: 'read_note' })).result.id;
    found.reached = reached(0, []);
    await fuzz(id);
    answers = [out(asan(IN_LIB))];
    expect((await call('native_replay', { program: 'parse', text: 'x', leadId: id })).result.area).toMatchObject({ crashedIn: 1 });
    const end = (await call('research_end', { id, learned: 'It crashes', untried: 'nothing' })).result;
    expect(end).toMatchObject({ crashedIn: 1, again: [] });
    expect((await call('findings_report')).result.markdown).toContain('By crash 1, how much is not measured');
    answers = [out('INFO: Seed: 5\n', 0)];
    one = [{ fn: 'read_note', file: '/src/src/tinymsg.c', line: 16, covered: 7, total: 8, unreached: [19] }];
    expect((await call('native_replay', { program: 'parse', text: 'ok', leadId: note })).result.area.reached).toMatchObject({ covered: 7, total: 8 });
  });
  it('puts crashes with one cause under one finding, checks the fix, and lets the tester take them apart', async () => {
    await build({ programs: [...recipe.programs, { name: 'other', path: '/delicti/other' }] });
    const crash = async (frames: string[]) => { answers = [out(asan(frames))]; return (await call('native_replay', { program: 'parse', text: frames[1] })).result; };
    await crash(IN_LIB); await crash(DEEPER);
    answers = [out('', 139)];
    expect((await call('native_replay', { program: 'parse', text: 'plain' })).result).toMatchObject({ crashId: 3, verdict: 'unplaced' });
    const same = (o: object = {}) => call('native_sameCause', { findingId: 1, findings: [2], crashes: [3], why: 'The length is never checked', ...o });
    answers = [out('', 0), out('', 0), out('', 0), out(asan(DEEPER))];
    expect((await same({ fixedProgram: 'parse' })).message).toContain('Crash 2 still happens');
    expect(e.store.listFindings()).toHaveLength(2);
    answers = [out('', 0)];
    expect((await same({ fixedProgram: 'parse' })).result).toMatchObject({ findingId: 1, crashes: [2, 3], checked: expect.stringContaining('made for parse, no longer crashes in parse') });
    expect(e.store.listFindings()).toMatchObject([{ id: 1, status: 'needs_review', evidence: { sameCause: [{ crashId: 2 }, { crashId: 3 }] } }]);
    expect((await map()).areas.find((a: any) => a.fn === 'read_note')).toMatchObject({ state: 'closed', learned: expect.stringContaining('Same cause as finding 1') });
    expect((await crash(DEEPER)).findingId).toBe(1);
    expect((await call('native_split', { crashId: 2 })).status).not.toBe('ok');
    const apart = (await e.dispatch(TESTER, 'native.split', { crashId: 2 })).result as any;
    expect(e.store.listCrashes().filter((c) => c.findingId === apart.findingId).map((c) => c.id).sort()).toEqual([2, 4]);
    // Rejecting the one that was kept says nothing about what the agent put under it.
    expect((await call('native_sameCause', { findingId: 1, findings: [apart.findingId], why: 'x' })).status).toBe('ok');
    await e.dispatch(TESTER, 'native.review', { findingId: 1, decision: 'reject', note: 'Not reachable' });
    expect(e.store.listFindings()).toMatchObject([{ status: 'needs_review', title: expect.stringContaining('read_note') }]);
    // The input of one test program says nothing about another.
    answers = [out(asan([IN_LIB[0], 'tinymsg_parse /src/src/tinymsg.c:30:1', IN_LIB[3]]))];
    const elsewhere = (await call('native_replay', { program: 'other', text: 'z' })).result.findingId;
    expect((await call('native_sameCause', { findingId: elsewhere, findings: [e.store.listFindings().find((f) => f.id !== elsewhere)!.id], why: 'x', fixedProgram: 'parse' })).message).toContain('different test programs');
    // One that was reviewed cannot be put away by an agent.
    const left = e.store.listFindings().find((f) => f.id !== elsewhere)!.id;
    await crash(['__asan_memcpy (/x+0x1)', 'tinymsg_free /src/src/tinymsg.c:50:1', 'LLVMFuzzerTestOneInput /delicti/p.c:4:1']);
    const fresh = Math.max(...e.store.listFindings().map((f) => f.id));
    await e.dispatch(TESTER, 'native.review', { findingId: left, decision: 'confirm', inputReachesIt: true, programIsCorrect: true });
    expect((await call('native_sameCause', { findingId: fresh, findings: [left], why: 'x' })).status).toBe('blocked');
  });
  it('rates a crash, asks whether it is known, and reports both with one build recipe', async () => {
    await build();
    answers = [out(asan(IN_LIB))]; await call('native_replay', { program: 'parse', text: 'x' });
    answers = [out(asan(DEEPER).replace('WRITE of', 'READ of'))]; await call('native_replay', { program: 'parse', text: 'y' });
    expect(e.store.listFindings().sort((a, b) => a.id - b.id).map(severityOf)).toEqual(['high', 'medium']);
    expect(unfinishedWork(e)!.short).toContain('2 crash findings not checked against known bugs');
    await call('findings_setOpinion', { id: 2, opinion: 'The length byte is trusted.', severity: 'critical' });
    await call('findings_setOpinion', { id: 2, known: { state: 'public', where: 'issue 7' } });
    await know(1);
    expect(unfinishedWork(e)!.short.join()).not.toContain('known bugs');
    for (const findingId of [1, 2]) await e.dispatch(TESTER, 'native.review', { findingId, decision: 'confirm', inputReachesIt: true, programIsCorrect: true, ...(findingId === 1 ? { severity: 'low' } : {}) });
    const md = (await call('findings_report')).result.markdown as string;
    expect(md).toContain('Source code: practice-lib');
    expect(md).toContain('Severity: Critical (suggested by the agent)');
    expect(md).toMatch(/Severity: Low {2}\n/);
    expect(md).toMatch(/Delicti did not check it\.\n\nThe length byte is trusted\.\n\nAlready known: yes\. issue 7/);
    expect(md.split('tinymsg_free(tinymsg_parse')).toHaveLength(2);
  });
  it('offers its tools only when there is source to build', async () => {
    expect(listTools(e).some((t) => t.name === 'native_build')).toBe(true);
    await e.dispatch(TESTER, 'source.remove', { name: 'practice-lib' });
    expect(listTools(e).some((t) => /^(native|research)/.test(t.name))).toBe(false);
  });
});

/** Needs Docker and a few minutes the first time: DELICTI_DOCKER=1 npx vitest run test/native.test.ts */
describe.skipIf(!process.env.DELICTI_DOCKER)('for real, in Docker', () => {
  beforeEach(() => open(new DockerSandbox()));
  it('runs scripts offline, hands back what they leave, and ends them in time', async () => {
    const b = await build(); expect(b.status).toBe('ok');
    const r = await call('native_script', { script: 'cat a.bin; id -u; echo made > /tmp/out/new.txt; curl -m 3 -s https://github.com || echo offline; touch /src/x || echo readonly; exit 3', files: [{ name: 'a.bin', base64: Buffer.from('hello ').toString('base64') }] });
    expect(r.result).toMatchObject({ exitCode: 3, output: expect.stringMatching(/^hello 65534\noffline\nreadonly/), files: [{ name: 'new.txt', base64: Buffer.from('made\n').toString('base64') }] });
    expect((await call('native_script', { script: 'sleep 30', seconds: 1 })).result).toMatchObject({ timedOut: true, exitCode: null });
  }, 1_200_000);
  afterEach(async () => { for (const b of e.store.listBuilds()) if (b.image) await new DockerSandbox().removeImage(b.image); e.close(); });

  it('goes from the practice library to a reproduced crash', { timeout: 900_000 }, async () => {
    const b = await build();
    expect(b.log + b.why).toContain('Built parse');
    const id = (await call('research_add', { title: 'Name', file: 'src/tinymsg.c', function: 'read_name' })).result.id;
    expect((await call('native_replay', { program: 'parse', file: 'examples/good.bin', leadId: id })).result).toMatchObject({ verdict: 'no-crash', area: { reached: { covered: expect.any(Number) } } });
    const r = (await call('native_replay', { program: 'parse', file: 'examples/bad.bin' })).result;
    expect(r).toMatchObject({ verdict: 'reproduced', type: 'heap-buffer-overflow', access: 'write', at: { fn: 'read_name', file: '/src/src/tinymsg.c' } });
  });
  it('measures time and memory', { timeout: 900_000 }, async () => {
    await e.dispatch(TESTER, 'native.setLimits', { memoryMb: 512, replaySeconds: 4 });
    const src = '#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\nint main(int c,char**v){int k=fgetc(fopen(v[1],"r"));if(k==\'m\')for(;;){char*p=malloc(1<<20);if(p)memset(p,1,1<<20);}while(k==\'t\');return 0;}\n';
    await build({ script: 'clang -O0 -o /delicti/cost /delicti/cost.c', files: { 'cost.c': src }, programs: [{ name: 'cost', path: '/delicti/cost' }] });
    const r = (await call('native_measure', { program: 'cost', inputs: ['x', 'm', 't'].map((x) => ({ name: x, base64: Buffer.from(x).toString('base64') })) })).result;
    expect(r.inputs.map((x: any) => x.usedUp)).toEqual([null, 'memory', 'time']);
    expect(r.inputs[0].peakMb).toBeLessThan(64);
    expect(e.store.listFindings()).toHaveLength(2);
  });
  it('finds the planted bug by itself, starting from a good example', { timeout: 900_000 }, async () => {
    await build();
    const id = (await call('native_fuzz', { program: 'parse', minutes: 0.3, seeds: ['examples/good.bin'] })).result.fuzzId;
    const f = (await call('native_fuzzing', { id, waitSeconds: 110 })).result;
    expect(f.why).toContain('1 different crash reproduced');
    expect(f.crashes.filter((c: any) => c.verdict === 'reproduced')).toMatchObject([{ type: 'heap-buffer-overflow', at: { fn: 'read_name' }, findingId: 1 }]);
    expect(f.stats.reached).toBeGreaterThan(10);
    expect(e.store.reachedBy('practice-lib', id)[0].map((x) => x.fn).sort()).toEqual(['read_name', 'read_note', 'tinymsg_free', 'tinymsg_parse']);
    expect(e.store.lastCorpus('practice-lib', 'parse').length).toBeGreaterThan(1);
    expect(f.stats.steady).toBe(true);
    console.log(f.stats, f.why, f.testProgram);
  });
  it('gives a script hosts of its own to play with, and no way out', async () => {
    await build();
    const py = `import socket\na=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);a.bind(('10.9.0.1',5000));b=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);b.bind(('10.9.0.2',0));b.sendto(b'x',('10.9.0.1',5000));print(a.recvfrom(9)[1][0])
m=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);m.bind(('',5001));m.setsockopt(socket.IPPROTO_IP,socket.IP_ADD_MEMBERSHIP,socket.inet_aton('224.1.1.1')+socket.inet_aton('10.9.0.1'));b.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton('10.9.0.2'));b.sendto(b'm',('224.1.1.1',5001));m.settimeout(3);print(m.recvfrom(9)[0])
s=socket.socket(socket.AF_INET6);s.bind(('fd00::2',0));print('six')`;
    const r = (await call('native_script', { script: 'python3 a.py; grep CapEff /proc/self/status; ip link add x type dummy 2>/dev/null || echo fixed; curl -m 3 -s http://1.1.1.1 || echo offline', files: [{ name: 'a.py', base64: Buffer.from(py).toString('base64') }] })).result;
    expect(r.output).toMatch(/^10\.9\.0\.2\nb'm'\nsix\nCapEff:\s+0+\nfixed\noffline/);
  }, 1_200_000);
  it('hands over what a run found when it is stopped early', { timeout: 300_000 }, async () => {
    await build();
    const id = (await call('native_fuzz', { program: 'parse', minutes: 10, seeds: ['examples/good.bin'] })).result.fuzzId;
    for (let i = 0; i < 100 && !e.store.getFuzz(id)!.stats?.crashes; i++) await new Promise((r) => setTimeout(r, 300));
    await call('native_stop', { fuzzId: id });
    const f = (await call('native_fuzzing', { id, waitSeconds: 110 })).result;
    expect(f).toMatchObject({ status: 'done', why: expect.stringMatching(/stopped early.*1 different crash reproduced/) });
    expect(e.store.reachedBy('practice-lib', id)[0].length).toBeGreaterThan(1);
  });
  it('knows the copy it fixed, runs both at once, and checks that the fix stops the crash', { timeout: 900_000 }, async () => {
    const b = await build({
      script: `mkdir -p out; sed 's/i < len; i++/i < len \\&\\& i < 15; i++/' src/tinymsg.c > out/fixed.c; cmp -s src/tinymsg.c out/fixed.c && exit 9\n${recipe.script}$CC $CFLAGS $FUZZER -Isrc /delicti/parse_fuzzer.c out/fixed.c -o /delicti/fixed\n`,
      programs: [...recipe.programs, { name: 'fixed', path: '/delicti/fixed' }],
    });
    expect(b).toMatchObject({ status: 'ok', altered: { '/src/out/fixed.c': 'src/tinymsg.c' } });
    const [a, c] = await Promise.all(['parse', 'fixed'].map(async (program) => (await call('native_fuzz', { program, minutes: 0.2, seeds: ['examples/good.bin'] })).result.fuzzId));
    const [plain, fixed] = await Promise.all([a, c].map(async (id) => (await call('native_fuzzing', { id, waitSeconds: 110 })).result));
    expect(plain.why).toContain('1 different crash reproduced');
    expect(fixed.why).toContain('It found no crash');
    expect(e.store.reachedBy('practice-lib', c)[0].every((f) => f.file === '/src/src/tinymsg.c' && f.copy === 'out/fixed.c')).toBe(true);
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
    expect(execFileSync('docker', ['ps', '-aq', '--filter', 'label=dev.delicti=1'], { encoding: 'utf8' }).trim()).toBe('');
    expect(execFileSync('docker', ['network', 'ls', '-q', '--filter', 'label=dev.delicti=1'], { encoding: 'utf8' }).trim()).toBe('');
  });
  it('leaves no container behind when it is closed during a build', { timeout: 120_000 }, async () => {
    const left = () => execFileSync('docker', ['ps', '-aq', '--filter', 'label=dev.delicti=1'], { encoding: 'utf8' }).split('\n').filter(Boolean);
    const before = left(), going = build({ script: 'sleep 300' });
    while (left().length < before.length + 2) await new Promise((r) => setTimeout(r, 300));
    await e.endJobs();
    expect(left().filter((id) => !before.includes(id))).toEqual([]);
    expect((await going).status).toBe('failed');
  });
  it('ends a build that takes too long or too much memory', { timeout: 900_000 }, async () => {
    await e.dispatch(TESTER, 'native.setLimits', { buildMinutes: 0.15, memoryMb: 256 });
    expect((await build({ script: 'sleep 300' })).why).toMatch(/minutes/);
    const big = await build({ script: 'python3 -c "x = bytearray(2_000_000_000)"' });
    expect(big.status).toBe('failed');
    expect(big.why).toMatch(/memory/);
  });
});
