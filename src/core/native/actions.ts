import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import type { Engine } from '../engine.js';
import { inside, SECRET_FILE, type SourceRoot } from '../source.js';
import type { NativeBuild } from '../store.js';
import { actorLabel, BlockedError, type Actor } from '../types.js';
import { judgeRuns, parseCrash, type Crash } from './crash.js';
import { CFLAGS, DEFAULT_NATIVE_LIMITS, PACKAGE_HOSTS, type NativeLimits, type Reached } from './sandbox.js';
import type { Program, Recipe } from './recipe.js';
import { areasOf, registerResearch, roundFor } from './research.js';

const MAX_INPUT = 5_000_000;
const KEEP_IMAGES = 3;
/** How long looking through what a fuzzing run found may take, on top of the run itself. */
const TRIAGE_MINUTES = 6;

const name = z.string().regex(/^[\w.-]{1,60}$/, 'letters, digits, dots and dashes only');
const added = z.string().regex(/^(?!.*\.\.)[\w.-]+(\/[\w.-]+)*$/, 'a relative path such as parse_fuzzer.c').max(200);
const program = z.object({
  name, path: z.string().regex(/^\/(src|delicti)\/(?!.*\.\.)[^\s\0]+$/, 'a path under /src or /delicti').max(300),
  args: z.array(z.string().max(300)).max(20).default(['{input}']).describe('{input} becomes the path of the input file.'),
});

/** What a run reached, short enough to read: the functions it got only partly through, most left first, and those it never entered. */
function reachedList(all: Reached[]) {
  const place = (f: Reached) => `${f.fn} (${f.file.replace(/^\/src\//, '')}:${f.line})`, never = all.filter((f) => !f.covered);
  return {
    ran: all.length - never.length, total: all.length,
    partly: all.filter((f) => f.covered && f.covered < f.total).sort((a, b) => (b.total - b.covered) - (a.total - a.covered)).slice(0, 25).map((f) => ({ function: place(f), reached: `${f.covered} of ${f.total}`, linesNotReached: f.unreached.slice(0, 25) })),
    never: never.sort((a, b) => b.total - a.total).slice(0, 40).map(place),
  };
}

/** Testing C and C++ code: building it in a container and replaying inputs that crash it. Needs a source folder, not a web target. */
export function registerNative(e: Engine) {
  registerResearch(e);
  const sources = () => e.store.kvGet<SourceRoot[]>('sources', []);
  const sourceOf = (n?: string) => {
    const all = sources(), s = n ? all.find((x) => x.name === n) : all.length === 1 ? all[0] : undefined;
    if (!s) throw new Error(all.length ? `Say which source: ${all.map((x) => x.name).join(', ')}` : 'There is no source code in this project. The tester adds it.');
    return s;
  };
  const noSource = () => !sources().length;
  const sandbox = () => { if (!e.services.sandbox) throw new Error('Building is not available here.'); return e.services.sandbox; };

  e.define({
    name: 'native.build', tool: 'native', effect: 'compute', hidden: noSource,
    schema: z.object({
      source: z.string().optional().describe('Which source, if there is more than one.'),
      script: z.string().min(1).max(20_000).describe('A bash script, run in /src as root inside the container, on a copy of the source.'),
      programs: z.array(program).min(1).max(20).describe('The test programs the script leaves behind.'),
      files: z.record(added, z.string().max(200_000)).default({}).describe('Files to add under /delicti, such as {"parse_fuzzer.c": "..."}. Keep your test programs here, not in /src, so a mistake in one is never taken for a bug in the project.'),
    }),
    description: `Build a C or C++ project in a sealed container (Ubuntu 24.04 with clang, cmake, make, ninja, autotools and git) so its code can be tested. The script starts in /src, a copy of the source. CC, CXX, CFLAGS and CXXFLAGS are set to clang with memory-error checks (${CFLAGS}): use them. Link a libFuzzer test program with $CC $CFLAGS $FUZZER. Only package sites (Ubuntu, GitHub, PyPI, Conan) can be reached, and only while building. The first build of each source waits for the tester's approval. Returns a build id at once: follow it with native.builds. The recipe is kept, so the same build can be made again without you.`,
    asks: (en, p) => { const s = sourceOf(p.source); return en.store.kvGet<string[]>('native.approved', []).includes(s.path) ? null : `this is the first build of ${s.name}, which runs its build scripts in a container on this computer`; },
    run: (en, p, actor, _reason, ctx) => {
      const source = sourceOf(p.source);
      if (en.computing) throw new BlockedError(`${en.computing} is still running. Wait for it to end.`);
      const bad = p.programs.find((x) => p.programs.filter((y) => y.name === x.name).length > 1);
      if (bad) throw new Error(`Two programs are named ${bad.name}.`);
      const recipe: Recipe = { script: p.script, files: p.files, programs: p.programs };
      const known = en.store.kvGet<string[]>('native.approved', []);
      if (!known.includes(source.path)) en.store.kvSet('native.approved', [...known, source.path]);
      const store = en.store;
      const id = store.addBuild({ author: actorLabel(actor), source: source.name, recipe, leadId: ctx.leadId });
      const work = en.compute(`build ${id}`, en.nativeLimits.buildMinutes, async (signal, limits) => {
        const origin = /^https:\/\/([\w.-]+)\//.exec(source.origin ?? '')?.[1];
        const r = await sandbox().build({ source, ...recipe, hosts: [...PACKAGE_HOSTS, ...(origin ? [origin] : [])], limits, signal });
        const notes = [r.refused.length ? `Refused: ${r.refused.join(', ')}. Only package sites can be reached.` : '', r.skipped.length ? `Not copied: ${r.skipped.slice(0, 10).join(', ')}${r.skipped.length > 10 ? ` and ${r.skipped.length - 10} more` : ''}.` : ''].filter(Boolean).join(' ');
        return () => {
          store.endBuild(id, { status: r.ok ? 'ok' : 'failed', why: [r.why, notes].filter(Boolean).join(' '), log: r.log, image: r.image });
          for (const old of store.listBuilds().filter((b) => b.source === source.name && b.image).slice(KEEP_IMAGES)) { void sandbox().removeImage(old.image!).catch(() => {}); store.dropImage(old.id); }
        };
      });
      void work.then((done) => done()).catch((err) => {
        // The project may have been closed meanwhile, and then there is nowhere to write it.
        try { store.endBuild(id, { status: 'failed', why: err instanceof Error ? err.message : String(err), log: '', image: null }); } catch { /* closed */ }
      }).finally(() => en.changed('native'));
      return { result: { buildId: id, status: 'running', next: `native.builds with id ${id} and waitSeconds says when it is done` }, detail: `build ${id}` };
    },
  });

  e.define({
    name: 'native.builds', tool: 'native', effect: 'read', hidden: noSource,
    schema: z.object({ id: z.number().int().optional(), waitSeconds: z.number().int().min(0).max(120).default(0).describe('Wait this long for a running build to end.'), logLines: z.number().int().min(1).max(2000).default(60) }),
    description: 'Builds of the source, newest first. With an id: one build with its recipe and the end of its log. Read the log when a build failed, fix the script, and build again.',
    run: async (en, p) => {
      if (!p.id) return { result: en.store.listBuilds().map(({ log: _l, recipe, ...b }) => ({ ...b, programs: recipe.programs.map((x: Program) => x.name) })) };
      const until = Date.now() + p.waitSeconds * 1000;
      let b = en.store.getBuild(p.id);
      while (b?.status === 'running' && Date.now() < until) { await new Promise((r) => setTimeout(r, 300)); b = en.store.getBuild(p.id); }
      if (!b) throw new Error(`No build ${p.id}`);
      return { result: { ...b, log: b.log.trimEnd().split('\n').slice(-p.logLines).join('\n') } };
    },
  });

  /** The build and program an action names, checked to be usable. */
  const programOf = (en: Engine, p: { buildId?: number; source?: string; program: string }) => {
    const build = p.buildId ? en.store.getBuild(p.buildId) : en.store.listBuilds().find((b) => b.status === 'ok' && b.image && (!p.source || b.source === p.source));
    if (!build) throw new Error(p.buildId ? `No build ${p.buildId}` : 'There is no working build yet. Use native.build first.');
    if (build.status !== 'ok' || !build.image) throw new Error(`Build ${build.id} cannot be used: ${build.image ? build.status : 'its image is gone, build it again'}.`);
    const prog = build.recipe.programs.find((x: Program) => x.name === p.program);
    if (!prog) throw new Error(`Build ${build.id} has no program ${p.program}. It has: ${build.recipe.programs.map((x: Program) => x.name).join(', ')}`);
    return { build, image: build.image, prog };
  };
  type Run = { exitCode: number | null; output: string; crash: Crash | null };
  const repeat = async (image: string, prog: Program, input: Buffer, times: number, limits: NativeLimits, signal: AbortSignal): Promise<Run[]> => {
    const runs: Run[] = [];
    for (let i = 0; i < times; i++) {
      const r = await sandbox().run(image, prog, input, limits, signal);
      if (signal.aborted) throw new BlockedError('It was stopped.');
      runs.push({ ...r, crash: r.timedOut ? { type: 'timeout', access: null, frames: [], at: null, where: 'unknown' as const, resource: true, key: 'timeout', trace: r.output.slice(-2000) } : parseCrash(r.output, r.exitCode) });
    }
    return runs;
  };
  /** Judges the runs of one input and writes down what they show. The only place a crash becomes a finding. */
  const record = (en: Engine, { actor, build, program, input, runs, leadId, roundId }: { actor: Actor; build: NativeBuild; program: string; input: Buffer; runs: Run[]; leadId: number | null; roundId: number | null }) => {
    const store = en.store;
    const v = judgeRuns(runs.map((r) => r.crash));
    const out = runs[0].output.trimEnd();
    if (!v.crash) return { verdict: v.verdict, why: v.why, exitCode: runs[0].exitCode, output: out.slice(-3000), crashId: null, findingId: null, type: null, at: null };
    const same = store.listCrashes().find((c) => c.key === v.crash!.key && c.source === build.source && c.verdict === 'reproduced');
    const crashId = store.addCrash({ author: actorLabel(actor), source: build.source, buildId: build.id, program, input, crash: v.crash, verdict: v.verdict, why: v.why, runs: runs.length, leadId, roundId });
    let findingId: number | null = same?.findingId ?? null, note = v.why;
    if (v.verdict === 'reproduced' && same?.rejected) note += ` The tester already looked at this one (crash ${same.id}) and rejected it: ${same.rejected}`;
    else if (v.verdict === 'reproduced' && findingId) note += ` It is the same problem as finding ${findingId}.`;
    else if (v.verdict === 'reproduced') {
      const at = v.crash.at!;
      findingId = store.addFinding({
        author: actorLabel(actor), kind: 'crash', status: 'needs_review', leadId, requestIds: [],
        title: `${describe(v.crash.type, v.crash.access)}: ${at.fn.replace(/\(.*$/, '')} in ${at.file!.replace(/^\/src\//, '')}:${at.line}`,
        proof: `${v.why} Not confirmed: somebody has to check that real outside input can reach it, and that the test program uses the code correctly.`,
        evidence: { crashId, trace: v.crash.trace, program, buildId: build.id },
      });
      en.placeFinding(findingId, [], leadId, actor);
      // One found without an area still gets its place in the code, so it can be dug into.
      if (!leadId) { const id = store.getFinding(findingId)?.leadId; if (id) store.addArea({ leadId: id, source: build.source, file: at.file!.replace(/^\/src\//, ''), fn: at.fn.replace(/\(.*$/, ''), reach: '', priority: 'high' }); }
    }
    if (findingId) store.setCrashFinding(crashId, findingId);
    en.changed('findings', 'access', 'leads');
    return { verdict: v.verdict, why: note, crashId, findingId, type: v.crash.type, access: v.crash.access, at: v.crash.at, trace: v.crash.trace };
  };

  e.define({
    name: 'native.replay', tool: 'native', effect: 'compute', hidden: noSource,
    schema: z.object({
      program: name.describe('The name of a test program from the build.'), buildId: z.number().int().optional().describe('Default: the latest build that worked.'),
      text: z.string().max(MAX_INPUT).optional().describe('The input as text.'), base64: z.string().max(MAX_INPUT * 1.4).optional().describe('The input as base64, for binary data.'),
      file: z.string().max(400).optional().describe('An input file in the source folder, such as tests/data/bad.bin.'), source: z.string().optional(),
      runs: z.number().int().min(3).max(20).default(5),
    }),
    asIs: ['text', 'base64'],
    description: 'Run a test program on one input, several times, each in a new container with no network. A crash that is the same every time and inside the project\'s own code becomes a finding that waits for the tester\'s review: say on it, with findings.setOpinion, how outside input reaches this code. A crash in your test program, one that comes and goes, or one from running out of memory or time does not.',
    run: async (en, p, actor, reason, ctx) => {
      if ([p.text, p.base64, p.file].filter((x) => x !== undefined).length !== 1) throw new Error('Give the input one way: text, base64 or file.');
      const { build, image, prog } = programOf(en, p);
      const input = p.file !== undefined ? readInput(sourceOf(p.source ?? build.source), p.file) : p.base64 !== undefined ? Buffer.from(p.base64, 'base64') : Buffer.from(p.text!, 'utf8');
      return en.compute(`replay of ${p.program}`, (p.runs * en.nativeLimits.replaySeconds) / 60, async (signal, limits) => {
        if (!(await sandbox().hasImage(image))) throw new Error(`The image of build ${build.id} is gone. Build it again.`);
        const runs = await repeat(image, prog, input, p.runs, limits, signal);
        return () => { const roundId = roundFor(en, actor, ctx.leadId, reason); if (roundId) en.store.countReplay(roundId); const result = record(en, { actor, build, program: p.program, input, runs, leadId: ctx.leadId, roundId }); return { result, detail: result.crashId ? `crash ${result.crashId}` : undefined }; };
      }).then((done) => done());
    },
  });

  e.define({
    name: 'native.fuzz', tool: 'native', effect: 'compute', hidden: noSource,
    schema: z.object({
      program: name.describe('The name of a libFuzzer test program from the build: one linked with $FUZZER.'), buildId: z.number().int().optional().describe('Default: the latest build that worked.'), source: z.string().optional(),
      minutes: z.number().min(0.1).max(60).default(5),
      seeds: z.array(z.string().max(400)).max(50).default([]).describe('Files or folders in the source to start from, such as tests/data. Real examples of the format help more than time does.'),
    }),
    description: 'Look for inputs that crash a test program, by running it on many changed inputs in a container with no network. Every crash found is replayed in clean containers, as native.replay does, and crashes with the same cause are counted once. A later run on the same program goes on from the inputs this one found. Returns an id at once: follow it with native.fuzzing. It also measures which lines of the project never ran. If the number of places reached stops growing early, the test program or the starting inputs do not get past a check in the code: read it, and improve them.',
    run: (en, p, actor, reason, ctx) => {
      if (en.computing) throw new BlockedError(`${en.computing} is still running. Wait for it to end.`);
      const { build, image, prog } = programOf(en, p);
      const store = en.store, seconds = Math.round(p.minutes * 60);
      const seeds = p.seeds.flatMap((x) => readSeeds(sourceOf(p.source ?? build.source), x));
      seeds.push(...store.lastCorpus(build.source, p.program));
      const roundId = roundFor(en, actor, ctx.leadId, reason);
      const id = store.addFuzz({ author: actorLabel(actor), source: build.source, buildId: build.id, program: p.program, minutes: p.minutes, leadId: ctx.leadId, roundId });
      const work = en.compute(`fuzzing ${p.program}`, p.minutes + TRIAGE_MINUTES, async (signal, limits) => {
        if (!(await sandbox().hasImage(image))) throw new Error(`The image of build ${build.id} is gone. Build it again.`);
        const r = await sandbox().fuzz(image, prog, seeds, seconds, limits, signal, (s) => { if (!signal.aborted) { store.fuzzStats(id, s); en.changed('native'); } });
        if (signal.aborted) throw new BlockedError('It was stopped.');
        if (!r.started) return () => { store.endFuzz(id, { status: 'failed', why: `${p.program} did not run as a fuzzer. Link it with $FUZZER and give it LLVMFuzzerTestOneInput, then read the log.`, stats: r.stats, log: r.log, crashIds: [], corpus: [] }); };
        // What each printed says which are the same. That only picks one of each to replay: it is the clean replay that counts.
        const until = Date.now() + (TRIAGE_MINUTES - 1) * 60_000, groups = new Map<string, Buffer>(), looked = r.crashes.filter((c) => c.output !== null);
        for (const c of looked) { const key = parseCrash(c.output!, null)?.key ?? 'none'; if (!groups.has(key)) groups.set(key, c.input); }
        const judged: { input: Buffer; runs: Run[] }[] = [];
        for (const input of groups.values()) if (Date.now() < until) judged.push({ input, runs: await repeat(image, prog, input, 5, limits, signal) });
        return () => {
          const results = judged.map((j) => record(en, { actor, build, program: p.program, ...j, leadId: ctx.leadId, roundId }));
          const good = results.filter((x) => x.verdict === 'reproduced').length, left = r.crashes.length - looked.length + groups.size - judged.length;
          const why = [!r.crashes.length ? 'It found no crash. That is not proof that there is none.' : `${r.crashes.length} crashing input${r.crashes.length === 1 ? '' : 's'}, ${good} different crash${good === 1 ? '' : 'es'} reproduced in the project.`,
            left > 0 ? `${left} ${left === 1 ? 'was' : 'were'} not looked at.` : '', r.stats.reached < 10 ? 'It reached very little code, so this says next to nothing. Check the test program and give it starting inputs.' : ''].filter(Boolean).join(' ');
          store.endFuzz(id, { status: 'done', why, stats: r.stats, log: r.log, crashIds: results.flatMap((x) => (x.crashId ? [x.crashId] : [])), corpus: r.corpus, reached: r.reached });
          en.changed('leads');
        };
      });
      void work.then((done) => done()).catch((err) => {
        try { store.endFuzz(id, { status: 'failed', why: err instanceof Error ? err.message : String(err), stats: null, log: '', crashIds: [], corpus: [] }); } catch { /* closed */ }
      }).finally(() => en.changed('native'));
      return { result: { fuzzId: id, status: 'running', startingInputs: seeds.length, next: `native.fuzzing with id ${id} and waitSeconds says how it goes` }, detail: `fuzzing ${id}` };
    },
  });

  e.define({
    name: 'native.fuzzing', tool: 'native', effect: 'read', hidden: noSource,
    schema: z.object({ id: z.number().int().optional(), waitSeconds: z.number().int().min(0).max(120).default(0).describe('Wait this long for a running one to end.'), logLines: z.number().int().min(0).max(2000).default(0) }),
    description: 'Fuzzing runs, newest first: inputs tried, how fast, places in the code reached, and crashes. With an id: one run, with the crashes that were replayed and, once it ended, which functions of the project ran in part and which never ran. `area` is the part of the code it was for.',
    run: async (en, p) => {
      if (!p.id) return { result: en.store.listFuzz().map(({ log: _l, ...f }) => f) };
      const until = Date.now() + p.waitSeconds * 1000;
      let f = en.store.getFuzz(p.id);
      while (f?.status === 'running' && Date.now() < until) { await new Promise((r) => setTimeout(r, 300)); f = en.store.getFuzz(p.id); }
      if (!f) throw new Error(`No fuzzing run ${p.id}`);
      const ran = f.status === 'done' ? (en.store.reachedBy(f.source, f.id)[0] ?? []) : [], area = f.leadId && f.status === 'done' ? areasOf(en).find((a) => a.id === f!.leadId) : undefined;
      const { log, ...rest } = f, lines = p.logLines || (f.status === 'failed' ? 40 : 0);
      return { result: { ...rest, crashes: f.crashIds.map((id) => en.store.getCrash(id)!).map((c) => ({ id: c.id, type: c.type, access: c.access, at: c.at, verdict: c.verdict, why: c.why, findingId: c.findingId })), ...(ran.length ? { functions: reachedList(ran) } : {}), ...(area ? { area: { id: area.id, title: area.title, function: area.fn, file: area.file, reached: area.reached } } : {}), ...(lines ? { log: log.trimEnd().split('\n').slice(-lines).join('\n') } : {}) } };
    },
  });

  e.define({
    name: 'native.crashes', tool: 'native', effect: 'read', hidden: noSource,
    schema: z.object({ id: z.number().int().optional(), withInput: z.boolean().default(false).describe('Include the input itself, as base64.') }),
    description: 'Crashes that were replayed, newest first. The ones with the same `key` are the same problem. With an id: one crash with its trace and how to reproduce it.',
    run: (en, p) => {
      if (!p.id) return { result: en.store.listCrashes().map(({ trace: _t, inputHash: _h, ...c }) => c) };
      const c = en.store.getCrash(p.id);
      if (!c) throw new Error(`No crash ${p.id}`);
      const b = en.store.getBuild(c.buildId), input = en.store.crashInput(c.id);
      return { result: { ...c, recipe: b?.recipe ?? null, inputSha256: createHash('sha256').update(input).digest('hex'), ...(p.withInput ? { base64: input.toString('base64') } : {}) } };
    },
  });

  e.define({
    name: 'native.review', tool: 'native', effect: 'setting', testerOnly: true,
    schema: z.discriminatedUnion('decision', [
      z.object({ findingId: z.number().int(), decision: z.literal('confirm'), inputReachesIt: z.literal(true), programIsCorrect: z.literal(true), note: z.string().max(4000).default('') }),
      z.object({ findingId: z.number().int(), decision: z.literal('reject'), note: z.string().min(1).max(4000) }),
    ]),
    description: 'The tester confirms a reproduced crash, after checking that real outside input can reach it and that the test program uses the code correctly, or rejects it. Tester only.',
    run: (en, p) => {
      const f = en.store.getFinding(p.findingId);
      if (!f || f.kind !== 'crash') throw new Error(`Finding ${p.findingId} is not a crash.`);
      if (f.status === 'confirmed') throw new Error('That one is already confirmed.');
      const seen = en.store.getCrash((f.evidence as { crashId: number }).crashId);
      if (p.decision === 'confirm') en.store.confirmCrash(f.id, `${seen?.why ?? ''} The tester checked that real outside input can reach it, and that the test program uses the code correctly.${p.note ? ` ${p.note}` : ''}`.trim(), { ...(f.evidence as object), byTester: true, review: { ts: Date.now(), note: p.note } });
      else en.store.rejectCrash(f.id, p.note);
      en.changed('findings', 'access', 'leads');
      return {};
    },
  });

  e.define({
    name: 'native.setLimits', tool: 'native', effect: 'setting', testerOnly: true,
    schema: z.object({
      memoryMb: z.number().int().min(128).max(65_536), cpus: z.number().min(0.25).max(64), diskMb: z.number().int().min(200).max(200_000),
      buildMinutes: z.number().min(0.1).max(240), replaySeconds: z.number().min(1).max(600), totalMinutes: z.number().min(1).max(10_000),
    }).partial(),
    description: 'What building and replaying may use. Tester only.',
    run: (en, p) => { en.store.kvSet('native.limits', { ...en.nativeLimits, ...p }); en.changed('settings'); return { result: en.nativeLimits }; },
  });
}

export const describe = (type: string, access: string | null) => {
  const plain: Record<string, string> = { 'heap-buffer-overflow': 'Heap buffer overflow', 'stack-buffer-overflow': 'Stack buffer overflow', 'global-buffer-overflow': 'Global buffer overflow', 'heap-use-after-free': 'Use after free', 'attempting-double-free': 'Double free', attempting: 'Bad free', 'stack-overflow': 'Stack overflow', SEGV: 'Invalid memory access' };
  return `${plain[type] ?? type.replace(/-/g, ' ')}${access ? ` (${access})` : ''}`;
};

/** A file, or the files directly in a folder, to start fuzzing from. */
function readSeeds(root: SourceRoot, rel: string): Buffer[] {
  const at = inside(root, rel);
  const files = fs.statSync(at).isDirectory() ? fs.readdirSync(at, { withFileTypes: true }).filter((f) => f.isFile()).map((f) => path.join(at, f.name)).slice(0, 1000) : [at];
  return files.filter((f) => !SECRET_FILE.test(path.basename(f)) && fs.statSync(f).size <= 100_000).map((f) => fs.readFileSync(f));
}

function readInput(root: SourceRoot, file: string): Buffer {
  const at = inside(root, file);
  if (!fs.statSync(at).isFile()) throw new Error(`${file} is not a file.`);
  if (fs.statSync(at).size > MAX_INPUT) throw new Error(`${file} is larger than 5 MB.`);
  return fs.readFileSync(at);
}

export function nativeLimitsOf(kv: Partial<NativeLimits>): NativeLimits { return { ...DEFAULT_NATIVE_LIMITS, ...kv }; }
