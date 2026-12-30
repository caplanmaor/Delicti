import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { callTool, Engine, TESTER } from '../src/core/index.js';
import { errorsIn, liveStats, wholeScript } from '../src/core/native/actions.js';
import { LIVE_SHOWN } from '../src/core/native/live.js';
import { DockerSandbox, type BuildJob, type Sandbox } from '../src/core/native/sandbox.js';

const DAEMON = path.resolve('scripts/practice-daemon'), recipe = JSON.parse(fs.readFileSync(path.join(DAEMON, 'recipe.json'), 'utf8'));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-live-'));
let e: Engine, n = 0;
const call = (name: string, args: Record<string, unknown> = {}) => callTool(e, 'script', name, { ...(/builds|crashes|fuzzing|findings_report/.test(name) ? {} : { reason: 'test' }), ...args }) as Promise<any>;
const open = async (sandbox: Sandbox) => { e = new Engine(path.join(tmp, `${++n}.db`)); e.services.sandbox = sandbox; await e.dispatch(TESTER, 'source.add', { path: DAEMON }); };
const build = async (over: Record<string, unknown> = {}) => { const r = await e.dispatch(TESTER, 'native.build', { ...recipe, ...over }) as any; expect(r.status, r.message).toBe('ok'); return (await call('native_builds', { id: r.result.buildId, waitSeconds: 120 })).result; };
const report = (fn: string) => `==9==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x5 at pc 0x5\nWRITE of size 20 at 0x5 thread T0\n    #0 0x5a in ${fn} /src/src/noted.c:26:3\n    #1 0x5b in serve /src/src/noted.c:41:5\n\nSUMMARY: AddressSanitizer\n`;

describe('reading a build', () => {
  it('finds the first errors and leaves out what only looks like one', () => {
    const log = 'checking for error.h... no such file\ncc -Werror -c a.c\na.c:3:1: warning: error: maybe\nld: x.o: undefined reference to `inflate\'\n  in main\nmake: *** [Makefile:3: all] Error 1\n';
    expect(errorsIn(log)).toEqual(["ld: x.o: undefined reference to `inflate'\n  in main"]);
    expect(errorsIn('all good\n')).toEqual([]);
  });
  it('makes one script of all its steps', () => {
    expect(wholeScript([], 'make')).toBe('make');
    const s = wholeScript([{ script: "echo 'a'", ok: true }, { script: 'false', ok: false }], 'echo end');
    expect(s).toMatch(/echo 'a'\nSTEP_1_\w+\n\)\n.*false\nSTEP_2_\w+\n\) \|\| true.*\necho end$/s);
  });
});

describe('servers, with the container stood in for', () => {
  let jobs: BuildJob[], say: (script: string, files: string[]) => { output: string; exitCode?: number; files?: { name: string; data: Buffer }[] }, asked: string[], result: Partial<Awaited<ReturnType<Sandbox['build']>>>;
  beforeEach(async () => {
    jobs = []; asked = []; result = {}; say = () => ({ output: 'x' });
    await open({
      build: async (j) => { jobs.push(j); j.onText?.('compiling\n'); return { ok: true, why: 'Built.', log: 'log', image: `img${jobs.length}`, skipped: [], refused: [], ...result }; },
      script: async (_i, script, files) => { const r = say(script, files.map((f) => f.name)); return { exitCode: 0, ms: 5, timedOut: false, files: [], ...r }; },
      shell: async (key, image, command, files) => { asked.push([key, image, command, ...files.map((f) => f.name)].join(' ')); return { exitCode: 0, output: 'root', ms: 5, timedOut: false, fresh: asked.length === 1 }; },
      run: async () => ({ exitCode: 139, output: '', ms: 1, timedOut: false }), hasImage: async () => true, removeImage: async () => {}, reach: async () => null,
    } satisfies Partial<Sandbox> as unknown as Sandbox);
  });
  afterEach(() => e.close());

  it('goes on from a build that failed, and keeps the way there', async () => {
    result = { ok: false, why: 'exit code 1', log: 'x.c:1:1: error: no such type\n' };
    expect(await build({ script: 'apt; false' })).toMatchObject({ status: 'failed', image: 'img1', errors: ['x.c:1:1: error: no such type'] });
    expect((await call('native_script', { script: 'x' })).status).toBe('error');
    // Nothing is approved twice for one source, and the shell opens in what the failed one left.
    expect((await call('native_shell', { command: 'id' })).result).toMatchObject({ output: 'root', buildId: 1, fresh: true });
    result = { missing: ['noted-plain'] };
    const b = await build({ from: 1, script: 'make', programs: [] });
    expect(jobs[1]).toMatchObject({ base: 'img1', script: 'make' });
    expect(b.recipe).toMatchObject({ before: [{ script: 'apt; false', ok: false }], programs: [{ name: 'noted' }] });
    expect(b.recipe.programs).toHaveLength(1);
    // The failed one is not needed any more.
    expect(e.store.getBuild(1)!.image).toBeNull();
    await call('native_shell', { command: 'import delicti_live' });
    expect(asked[1]).toBe('2 img2 import delicti_live delicti_live.py');
  });
  it('gives a short script a place next to builds, and shows what runs', async () => {
    await build();
    await e.dispatch(TESTER, 'native.setLimits', { parallel: 1 });
    let free!: () => void; const hold = new Promise<void>((r) => { free = r; });
    const was = e.services.sandbox!;
    e.services.sandbox = { ...was, build: async (j) => { j.onText?.('halfway\n'); await hold; return was.build(j); } };
    const id = ((await e.dispatch(TESTER, 'native.build', recipe)) as any).result.buildId;
    expect((await call('native_script', { script: 'x' })).status).toBe('ok');
    expect((await call('native_builds', { id })).result).toMatchObject({ status: 'running', log: 'halfway' });
    free();
    expect((await call('native_builds', { id, waitSeconds: 5 })).result.status).toBe('ok');
  });
  it('records a crash of a server, and says so when a script printed one unasked', async () => {
    await build();
    say = () => ({ output: report('set_title'), exitCode: 77 });
    expect((await call('native_script', { script: './poc' })).result).toMatchObject({ noticed: expect.stringContaining('set_title') });
    expect(e.store.listFindings()).toEqual([]);
    const r = (await call('native_script', { script: './poc', crash: true })).result;
    expect(r.crash).toMatchObject({ verdict: 'reproduced', findingId: 1 });
    expect(e.store.getFinding(1)).toMatchObject({ kind: 'crash', status: 'needs_review', proof: expect.stringContaining('printed by a script of the agent'), evidence: { script: './poc' } });
    await e.dispatch(TESTER, 'native.review', { findingId: 1, decision: 'confirm', inputReachesIt: true, programIsCorrect: true });
    expect((await call('findings_report')).result.markdown).toMatch(/\.\/poc[\s\S]*### The crash[\s\S]*set_title/);
    let k = 0; say = () => ({ output: k++ ? 'fine' : report('show_note') });
    expect((await call('native_script', { script: './poc2', crash: true })).result.crash.verdict).toBe('unstable');
  });
  it('compares amounts when the control shows the same', async () => {
    await build();
    say = (s) => ({ output: s.startsWith('export DELICTI_CONTROL') ? 'grew 3 MB' : 'grew 900 MB' });
    const shows = { title: 'Memory grows without a limit', text: 'grew', why: 'noted.c:30 keeps everything' };
    expect((await call('native_script', { script: 'x', shows })).result.recorded).toMatch(/compare the amounts.*limits\(\).*grew 3 MB/);
    say = () => ({ output: 'Traceback\nKeyError: 3', exitCode: 1 });
    expect((await call('native_script', { script: 'x', shows })).result.recorded).toContain('exit code 1: KeyError: 3');
  });
  it('plays every hit again before it counts', async () => {
    await build();
    const hit = (kind: string, key: string, real?: null) => Buffer.from(JSON.stringify({ kind, key, sessions: [[key]], ...(real === null ? { real } : {}) }));
    const hits: Record<string, Buffer> = { 'live-1.json': hit('crash', 'overflow'), 'live-2.json': hit('hang', 'hang'), 'live-3.json': hit('memory', 'memory'), 'live-4.json': hit('crash', 'other', null) };
    say = (s) => {
      const f = /DELICTI_REPLAY=(\S+)/.exec(s)?.[1], control = s.includes('DELICTI_CONTROL=1');
      if (!f) return { output: 'DELICTI-LIVE {"sessions":50,"steps":200,"seconds":10,"starts":4,"hits":4,"kinds":3,"answers":{"OK":90,"NO":9},"seen":{"overflow":9}}\n', files: Object.entries(hits).map(([name, data]) => ({ name, data })) };
      if (f === 'live-1.json') return { output: report('set_title'), exitCode: 77 };
      if (f === 'live-2.json') return { output: control ? 'nothing went wrong' : LIVE_SHOWN.hang.says };
      return { output: f === 'live-3.json' ? LIVE_SHOWN.memory.says : 'nothing went wrong' };
    };
    const id = (await call('native_live', { name: 'port', script: 'import delicti_live as live' })).result.fuzzId;
    const f = (await call('native_fuzzing', { id, waitSeconds: 5 })).result;
    expect(f).toMatchObject({ status: 'done', stats: { runs: 50, reached: 3 }, testProgram: { verdict: 'weak', mend: [expect.stringContaining('overflow came 9 times')] } });
    expect(f.why).toMatch(/finding 1, 2\..*memory \(the control run does the same\).*other \(only in the corrected copy\)/);
    expect(e.store.listFindings().map((x) => [x.kind, x.status]).sort()).toEqual([['crash', 'needs_review'], ['shown', 'needs_review']]);
    // The input is a session, so a fixed program that takes files cannot clear it.
    e.store.addCrash({ ...e.store.getCrash(1)!, input: Buffer.from('y'), crash: { ...e.store.getCrash(1)!, frames: [], where: 'unknown', resource: false } } as any);
    expect((await call('native_sameCause', { findingId: 1, crashes: [2], why: 'x', fixedProgram: 'noted' })).message).toMatch(/drives a server/);
  });
  it('keeps a crash of a normal build with the finding of the same input', async () => {
    await build();
    const run = e.services.sandbox!.run;
    e.services.sandbox!.run = async () => ({ exitCode: 77, output: report('set_title'), ms: 1, timedOut: false });
    expect((await call('native_replay', { program: 'noted', text: 'a' })).result.findingId).toBe(1);
    e.services.sandbox!.run = run;
    expect((await call('native_replay', { program: 'noted-plain', text: 'a' })).result).toMatchObject({ verdict: 'unplaced', findingId: 1, why: expect.stringContaining('a normal build crashes too') });
    expect((await call('native_replay', { program: 'noted-plain', text: 'b' })).result.findingId).toBeNull();
    expect(e.store.getFinding(1)!.evidence).toMatchObject({ normalBuild: { program: 'noted-plain' } });
  });
  it('reads only a whole line about how it goes', () => {
    expect(liveStats('DELICTI-LIVE {"sessions":5')).toBeNull();
    expect(liveStats('DELICTI-LIVE {"sessions":5,"seconds":2,"hits":0,"kinds":1,"steps":9}')).toMatchObject({ runs: 5, perSecond: 2.5 });
  });
});

/** Needs Docker: DELICTI_DOCKER=1 npx vitest run test/live.test.ts */
describe.skipIf(!process.env.DELICTI_DOCKER)('a real server, in Docker', () => {
  beforeEach(() => open(new DockerSandbox()));
  afterEach(async () => { await e.endJobs(); for (const b of e.store.listBuilds()) if (b.image) await new DockerSandbox().removeImage(b.image); e.close(); });

  const script = fs.readFileSync(path.join(DAEMON, 'live.py'), 'utf8').replace(/\r\n/g, '\n');
  it('searches on in a corrected copy, and tries what it finds on the code as it is', { timeout: 1_200_000 }, async () => {
    const b = await build({ script: `${recipe.script}cp -a /src /src-fixed && cd /src-fixed && sed -i 's/free(current); }/free(current); current = 0; }/; s/for (;;) pause();/say(fd, "OK\\\\n");/' src/noted.c && $CC $CFLAGS -o noted src/noted.c\n` });
    expect(b.status, b.why + b.log).toBe('ok');
    const text = script.replace("['/src/noted']", "['/src-fixed/noted']").replace('wait=2)', "wait=2, real=['/src/noted'], seed=5)");
    const id = (await call('native_live', { name: 'fixed', script: text, minutes: 0.5 })).result.fuzzId;
    let f; do f = (await call('native_fuzzing', { id, waitSeconds: 100 })).result; while (f.status === 'running');
    console.log(f.why, JSON.stringify(f.stats), e.store.getFuzz(id)!.log.slice(-1800));
    expect(Object.keys(f.stats.seen).join()).not.toContain('use-after-free');
    expect(e.store.listFindings().map((x) => x.title).join()).toMatch(/Heap buffer overflow \(write\)/);
    expect((await call('native_script', { script: 'python3 -c "import delicti_live; help(delicti_live.fuzz)"' })).result.output).toContain('honest()');
  });
  it('keeps a shell, finds the planted mistakes, and measures what has no limit', { timeout: 1_200_000 }, async () => {
    const failed = await build({ script: 'echo one > /src/step; $CC -o noted src/missing.c' });
    expect(failed).toMatchObject({ status: 'failed', errors: [expect.stringContaining('missing.c')] });
    const b = await build({ from: failed.id });
    expect(b.status, b.why + b.log).toBe('ok');
    const sh = async (command: string, over = {}) => (await call('native_shell', { command, ...over })).result;
    expect((await sh('cat step; /plain/noted 7100 > /dev/null 2>&1 & echo $!; id -u')).output).toMatch(/one|0/);
    expect((await sh("cat step; exec 3<>/dev/tcp/127.0.0.1/7100; echo 'LOGIN guest' >&3; head -1 <&3; touch /src/mine; curl -m 3 -s https://github.com || echo offline")).output).toMatch(/one\nOK hello\noffline/);
    expect(await sh('ls /src/mine; exit 4')).toMatchObject({ exitCode: 4, output: '/src/mine\n' });
    expect(await sh('ls /src/mine', { fresh: true })).toMatchObject({ fresh: true, exitCode: 2 });
    // Closing waits until the container is gone, also when somebody else began to close it.
    const shells = () => execFileSync('docker', ['ps', '-aq', '--filter', 'name=delicti-shell-'], { encoding: 'utf8' }).split('\n').filter(Boolean).length, open = shells();
    await e.endJobs();
    expect(shells()).toBe(open - 1);

    const live = async (name: string, text: string, minutes: number) => { const id = (await call('native_live', { name, script: text, minutes })).result.fuzzId; let f; do f = (await call('native_fuzzing', { id, waitSeconds: 100 })).result; while (f.status === 'running'); console.log(name, f.why, JSON.stringify(f.stats), e.store.getFuzz(id)!.log.slice(-1500)); return f; };
    await live('noted', script.replace('wait=2)', 'wait=2, seed=5)'), 0.7);
    const titles = () => e.store.listFindings().map((x) => x.title).join('\n');
    expect(titles()).toMatch(/Use after free/); expect(titles()).toMatch(/stops answering/);
    expect(e.store.listFindings().every((x) => x.status === 'needs_review')).toBe(true);

    const limits = `import socket\nfrom delicti_live import Server, limits\ndef go(text):\n    s = socket.create_connection(('127.0.0.1', 7000), 2); s.settimeout(2)\n    for t in (b'LOGIN guest\\n', text): s.sendall(t); s.recv(100)\n    s.close()\nlimits(Server(['/plain/noted'], ready=7000), lambda i: go(b'KEEP 1000000\\n'), lambda i: go(b'KEEP 10\\n'), times=100)`;
    const r = (await call('native_script', { script: 'exec python3 -u l.py', files: [{ name: 'l.py', base64: Buffer.from(limits).toString('base64') }], shows: { title: 'KEEP holds memory without a limit', text: 'NO LIMIT', why: 'src/noted.c: keep never frees, and nothing counts.' } })).result;
    expect(r.recorded, r.output).toMatch(/^Finding \d+/);
  });
});
