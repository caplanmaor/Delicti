import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { z } from 'zod';
import type { Engine } from '../engine.js';
import { inside, type SourceRoot } from '../source.js';
import { actorLabel, BlockedError } from '../types.js';
import { judgeRuns, parseCrash, type Crash } from './crash.js';
import { CFLAGS, DEFAULT_NATIVE_LIMITS, PACKAGE_HOSTS, type NativeLimits } from './sandbox.js';
import type { Program, Recipe } from './recipe.js';

const MAX_INPUT = 5_000_000;
const KEEP_IMAGES = 3;

const name = z.string().regex(/^[\w.-]{1,60}$/, 'letters, digits, dots and dashes only');
const added = z.string().regex(/^(?!.*\.\.)[\w.-]+(\/[\w.-]+)*$/, 'a relative path such as parse_fuzzer.c').max(200);
const program = z.object({
  name, path: z.string().regex(/^\/(src|delicti)\/(?!.*\.\.)[^\s\0]+$/, 'a path under /src or /delicti').max(300),
  args: z.array(z.string().max(300)).max(20).default(['{input}']).describe('{input} becomes the path of the input file.'),
});

/** Testing C and C++ code: building it in a container and replaying inputs that crash it. Needs a source folder, not a web target. */
export function registerNative(e: Engine) {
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
    description: `Build a C or C++ project in a sealed container (Ubuntu 24.04 with clang, cmake, make, ninja, autotools and git) so its code can be tested. The script starts in /src, a copy of the source. CC, CXX, CFLAGS and CXXFLAGS are set to clang with memory-error checks (${CFLAGS}): use them. Link a libFuzzer test program with $FUZZER. Only package sites (Ubuntu, GitHub, PyPI, Conan) can be reached, and only while building. The first build of each source waits for the tester's approval. Returns a build id at once: follow it with native.builds. The recipe is kept, so the same build can be made again without you.`,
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
    run: async (en, p, actor, _reason, ctx) => {
      if ([p.text, p.base64, p.file].filter((x) => x !== undefined).length !== 1) throw new Error('Give the input one way: text, base64 or file.');
      const build = p.buildId ? en.store.getBuild(p.buildId) : en.store.listBuilds().find((b) => b.status === 'ok' && b.image && (!p.source || b.source === p.source));
      if (!build) throw new Error(p.buildId ? `No build ${p.buildId}` : 'There is no working build yet. Use native.build first.');
      if (build.status !== 'ok' || !build.image) throw new Error(`Build ${build.id} cannot be used: ${build.image ? build.status : 'its image is gone, build it again'}.`);
      const prog = build.recipe.programs.find((x: Program) => x.name === p.program);
      if (!prog) throw new Error(`Build ${build.id} has no program ${p.program}. It has: ${build.recipe.programs.map((x: Program) => x.name).join(', ')}`);
      const input = p.file !== undefined ? readInput(sourceOf(p.source ?? build.source), p.file) : p.base64 !== undefined ? Buffer.from(p.base64, 'base64') : Buffer.from(p.text!, 'utf8');
      const store = en.store, image = build.image;
      return en.compute(`replay of ${p.program}`, (p.runs * en.nativeLimits.replaySeconds) / 60, async (signal, limits) => {
        if (!(await sandbox().hasImage(image))) throw new Error(`The image of build ${build.id} is gone. Build it again.`);
        const runs: { exitCode: number | null; output: string; crash: Crash | null }[] = [];
        for (let i = 0; i < p.runs; i++) {
          const r = await sandbox().run(image, prog, input, limits, signal);
          if (signal.aborted) throw new BlockedError('The replay was stopped.');
          runs.push({ ...r, crash: r.timedOut ? { type: 'timeout', access: null, frames: [], at: null, where: 'unknown' as const, resource: true, key: 'timeout', trace: r.output.slice(-2000) } : parseCrash(r.output, r.exitCode) });
        }
        return () => {
          const v = judgeRuns(runs.map((r) => r.crash));
          const out = runs[0].output.trimEnd();
          if (!v.crash) return { result: { verdict: v.verdict, why: v.why, exitCode: runs[0].exitCode, output: out.slice(-3000) } };
          const same = store.listCrashes().find((c) => c.key === v.crash!.key && c.source === build.source && c.verdict === 'reproduced');
          const crashId = store.addCrash({ author: actorLabel(actor), source: build.source, buildId: build.id, program: p.program, input, crash: v.crash, verdict: v.verdict, why: v.why, runs: p.runs, leadId: ctx.leadId });
          let findingId: number | null = same?.findingId ?? null, note = v.why;
          if (v.verdict === 'reproduced' && same?.rejected) note += ` The tester already looked at this one (crash ${same.id}) and rejected it: ${same.rejected}`;
          else if (v.verdict === 'reproduced' && findingId) note += ` It is the same problem as finding ${findingId}.`;
          else if (v.verdict === 'reproduced') {
            const at = v.crash.at!;
            findingId = store.addFinding({
              author: actorLabel(actor), kind: 'crash', status: 'needs_review', leadId: ctx.leadId, requestIds: [],
              title: `${describe(v.crash.type, v.crash.access)}: ${at.fn.replace(/\(.*$/, '')} in ${at.file!.replace(/^\/src\//, '')}:${at.line}`,
              proof: `${v.why} Not confirmed: somebody has to check that real outside input can reach it, and that the test program uses the code correctly.`,
              evidence: { crashId, trace: v.crash.trace, program: p.program, buildId: build.id },
            });
            en.placeFinding(findingId, [], ctx.leadId, actor);
          }
          if (findingId) store.setCrashFinding(crashId, findingId);
          en.changed('findings', 'access', 'leads');
          return { result: { verdict: v.verdict, why: note, crashId, findingId, type: v.crash.type, access: v.crash.access, at: v.crash.at, trace: v.crash.trace }, detail: `crash ${crashId}` };
        };
      }).then((done) => done());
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

function readInput(root: SourceRoot, file: string): Buffer {
  const at = inside(root, file);
  if (!fs.statSync(at).isFile()) throw new Error(`${file} is not a file.`);
  if (fs.statSync(at).size > MAX_INPUT) throw new Error(`${file} is larger than 5 MB.`);
  return fs.readFileSync(at);
}

export function nativeLimitsOf(kv: Partial<NativeLimits>): NativeLimits { return { ...DEFAULT_NATIVE_LIMITS, ...kv }; }
