import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import type { Engine } from '../engine.js';
import { inside, SECRET_FILE, type SourceRoot } from '../source.js';
import type { NativeBuild, NativeCrash } from '../store.js';
import { actorLabel, BlockedError, type Actor } from '../types.js';
import { original, reachedIn } from './copies.js';
import { changedIn, judgeRuns, parseCrash, type Crash } from './crash.js';
import { CFLAGS, DEFAULT_NATIVE_LIMITS, type FuzzStats, PACKAGE_HOSTS, type Measured, type NativeLimits, type Reached } from './sandbox.js';
import type { Program, Recipe } from './recipe.js';
import { LIVE, LIVE_FILE, LIVE_MARK, LIVE_SHOWN } from './live.js';
import { SEVERITIES, type Severity } from '../severity.js';
import { dictionaryFor, gradeRun } from './workshop.js';
import { areasOf, closeArea, registerResearch, roundFor } from './research.js';

/** What the agent says about a finding, next to its opinion. */
export interface AgentView { severity?: Severity; known?: { state: 'public' | 'not-found' | 'unchecked'; where: string } }
/** A crash the agent put under a finding because it has the same cause. `checked` is what Delicti saw for itself. */
export interface SameCause { crashId: number; title: string; why: string; checked: string }

const MAX_INPUT = 5_000_000;
const KEEP_IMAGES = 3;
/** How long looking through what a fuzzing run found may take, on top of the run itself. */
const TRIAGE_MINUTES = 6;
/** What libFuzzer prints first. */
const FUZZER_RAN = /^INFO: Seed: /m;

/** The lines of a build log that say what went wrong first. The end of a log is most often only what followed from it. */
export function errorsIn(log: string, max = 5): string[] {
  const all = log.split('\n'), out: string[] = [];
  for (let i = 0; i < all.length && out.length < max; i++) {
    if (!/\berror\b\s*:|\bfatal( error)?\b\s*:|undefined (reference|symbol)|command not found|No such file or directory|cannot (find|open|execute)|No rule to make|multiple definition|unable to locate package|^E: |\bKilled\b|not found\.?$/i.test(all[i]) || /\b(warning|note)\b\s*:|^checking |ignored\)|-W?error|^\+? ?(rm|test) /i.test(all[i])) continue;
    out.push(all.slice(i, i + 3).filter((l, n) => !n || /^\s/.test(l)).map((l) => l.slice(0, 400)).join('\n'));
    i += 2;
  }
  return [...new Set(out)];
}
/** The scripts that led to a build, as one that makes it again from the source. One that failed is run the same way, and what it got done stays. */
export function wholeScript(before: { script: string; ok: boolean }[], script: string): string {
  if (!before.length) return script;
  return `${before.map((b, i) => { const mark = `STEP_${i + 1}_${createHash('sha256').update(b.script).digest('hex').slice(0, 8)}`; return `bash -euo pipefail <(cat <<'${mark}'\n${b.script.trimEnd()}\n${mark}\n)${b.ok ? '' : ' || true  # it ended with an error, and the next step goes on from there'}\n`; }).join('')}${script}`;
}
/** A script that drives a server takes the place of a program. The colon keeps it apart from any real one. */
const BY_SCRIPT = /^(live|script):/;
const scriptFile = z.object({ name: z.string().regex(/^[A-Za-z0-9_][A-Za-z0-9._-]{0,80}$/), base64: z.string().max(MAX_INPUT * 1.4) });
type Files = { name: string; base64: string }[];
/** Delicti's module for running servers goes next to every script that names it. */
const withLive = (script: string, files: Files) => { const all = files.map((f) => ({ name: f.name, data: Buffer.from(f.base64, 'base64') })); return all.some((f) => f.name === LIVE_FILE) || !(script.includes('delicti_live') || all.some((f) => f.data.length < 1_000_000 && f.data.includes('delicti_live'))) ? all : [...all, { name: LIVE_FILE, data: Buffer.from(LIVE) }]; };
const lastWords = (output: string) => output.trim().split('\n').at(-1)!.slice(0, 300);

const name = z.string().regex(/^[\w.-]{1,60}$/, 'letters, digits, dots and dashes only');
const added = z.string().regex(/^(?!.*\.\.)[\w.-]+(\/[\w.-]+)*$/, 'a relative path such as parse_fuzzer.c').max(200);
const program = z.object({
  name, path: z.string().regex(/^\/(src|delicti|plain)\/(?!.*\.\.)[^\s\0]+$/, 'a path under /src, /delicti or /plain').max(300),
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
      from: z.number().int().optional().describe('Go on from this build, also from one that failed: the script then runs in what that one left, so nothing is built twice. Files and programs of it are kept.'),
      script: z.string().min(1).max(20_000).describe('A bash script, run in /src as root inside the container, on a copy of the source.'),
      programs: z.array(program).max(20).default([]).describe('The programs the script leaves behind, at least one unless `from` has some.'),
      files: z.record(added, z.string().max(200_000)).default({}).describe('Files to add under /delicti, such as {"parse_fuzzer.c": "..."}. Keep your test programs here, not in /src, so a mistake in one is never taken for a bug in the project. To look past a bug you already found, correct it in a copy of the file under /src and build that: what is seen in the copy counts for the original.'),
    }),
    description: `Build a C or C++ project in a sealed container (Ubuntu 24.04 with clang, cmake, make, ninja, autotools and git) so its code can be tested. The script starts in /src, a copy of the source. CC, CXX, CFLAGS and CXXFLAGS are set to clang with memory-error checks (${CFLAGS}): use them. Link a libFuzzer test program with $CC $CFLAGS $FUZZER. If a project drops CFLAGS when it links, put them into CC. For a normal build next to it: plain './configure && make' runs a command in /plain, a second copy of the source, with gcc and no checks. Several builds and runs can go on at once, and more wait their turn. Only package sites (Ubuntu, GitHub, PyPI, Conan) can be reached, and only while building. The first build of each source waits for the tester's approval. Returns a build id at once: follow it with native.builds. The recipe is kept, so the same build can be made again without you.`,
    asks: (en, p) => { const s = sourceOf(p.source ?? (p.from !== undefined ? en.store.getBuild(p.from)?.source : undefined)); return en.store.kvGet<string[]>('native.approved', []).includes(s.path) ? null : `this is the first build of ${s.name}, which runs its build scripts in a container on this computer`; },
    run: (en, p, actor, _reason, ctx) => {
      const base = p.from !== undefined ? en.store.getBuild(p.from) : null;
      if (p.from !== undefined && !base?.image) throw new Error(`Build ${p.from} left nothing to go on from. Start without it.`);
      const source = sourceOf(p.source ?? base?.source);
      if (base && base.source !== source.name) throw new Error(`Build ${base.id} is of ${base.source}.`);
      const programs = [...p.programs, ...(base?.recipe.programs ?? []).filter((x: Program) => !p.programs.some((y) => y.name === x.name))], files = { ...(base?.recipe.files ?? {}), ...p.files };
      if (!programs.length) throw new Error('Name the programs the script leaves behind.');
      const before = base ? [...(base.recipe.before ?? []), { script: base.recipe.script, ok: base.status === 'ok' }] : undefined;
      const bad = p.programs.find((x) => p.programs.filter((y) => y.name === x.name).length > 1);
      if (bad) throw new Error(`Two programs are named ${bad.name}.`);
      const recipe: Recipe = { script: p.script, files, programs, ...(before ? { before } : {}) };
      const known = en.store.kvGet<string[]>('native.approved', []);
      if (!known.includes(source.path)) en.store.kvSet('native.approved', [...known, source.path]);
      const store = en.store;
      const id = store.addBuild({ author: actorLabel(actor), source: source.name, recipe, leadId: ctx.leadId });
      const work = en.compute(`build ${id}`, en.nativeLimits.buildMinutes, async (signal, limits) => {
        const origin = /^https:\/\/([\w.-]+)\//.exec(source.origin ?? '')?.[1];
        const r = await sandbox().build({ source, script: recipe.script, files, programs, ...(base ? { base: base.image! } : {}), hosts: [...PACKAGE_HOSTS, ...(origin ? [origin] : [])], limits, signal, onText: (t) => en.hears(`build ${id}`, t) });
        const notes = [r.refused.length ? `Refused: ${r.refused.join(', ')}. Only package sites can be reached.` : '', r.skipped.length ? `Not copied: ${r.skipped.slice(0, 10).join(', ')}${r.skipped.length > 10 ? ` and ${r.skipped.length - 10} more` : ''}.` : '',
          ...Object.entries(r.altered ?? {}).slice(0, 10).map(([at, a]) => (at === `/src/${a.of}` ? `The build changed ${a.of}.` : `${at.slice(5)} is a changed copy of ${a.of}, and counts as it.`))].filter(Boolean).join(' ');
        return () => {
          store.endBuild(id, { status: r.ok ? 'ok' : 'failed', why: [r.why, notes].filter(Boolean).join(' '), log: r.log, image: r.image, altered: r.altered });
          if (r.missing?.length) store.setBuildRecipe(id, { ...recipe, programs: programs.filter((x) => !r.missing!.includes(x.name)) });
          const inUse = new Set(store.listFuzz().filter((f) => f.status === 'running').map((f) => f.buildId));
          const kept = store.listBuilds().filter((b) => b.source === source.name && b.image), good = kept.filter((b) => b.status === 'ok');
          // One that failed is worth keeping only until a later one went through.
          for (const old of [...good.slice(KEEP_IMAGES), ...kept.filter((b) => b.status === 'failed' && b.id !== kept[0].id)].filter((b) => !inUse.has(b.id))) { void sandbox().removeImage(old.image!).catch(() => {}); store.dropImage(old.id); }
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
    description: 'Builds of the source, newest first. With an id: one build with its recipe, the end of its log, also while it runs, and the first `errors` in it when it failed. Fix the script then, and build again with `from`, or look around in it with native.shell.',
    run: async (en, p) => {
      if (!p.id) return { result: en.store.listBuilds().map(({ log: _l, altered: _a, recipe, ...b }) => ({ ...b, programs: recipe.programs.map((x: Program) => x.name) })) };
      const until = Date.now() + p.waitSeconds * 1000;
      let b = en.store.getBuild(p.id);
      while (b?.status === 'running' && Date.now() < until) { await new Promise((r) => setTimeout(r, 300)); b = en.store.getBuild(p.id); }
      if (!b) throw new Error(`No build ${p.id}`);
      const log = b.status === 'running' ? en.outputOf(`build ${b.id}`).text : b.log;
      return { result: { ...b, ...(b.status === 'failed' ? { errors: errorsIn(log) } : {}), altered: Object.fromEntries(Object.entries(b.altered).map(([at, a]) => [at, a.of])), log: log.trimEnd().split('\n').slice(-p.logLines).join('\n') } };
    },
  });

  /** The build and program an action names, checked to be usable. */
  const programOf = (en: Engine, p: { buildId?: number; source?: string; program: string }) => {
    const build = p.buildId ? en.store.getBuild(p.buildId) : en.store.listBuilds().find((b) => b.status === 'ok' && b.image && (!p.source || b.source === p.source) && b.recipe.programs.some((x: Program) => x.name === p.program))
      ?? en.store.listBuilds().find((b) => b.status === 'ok' && b.image && (!p.source || b.source === p.source));
    if (!build) throw new Error(p.buildId ? `No build ${p.buildId}` : 'There is no working build yet. Use native.build first.');
    if (build.status !== 'ok' || !build.image) throw new Error(`Build ${build.id} cannot be used: ${build.image ? build.status : 'its image is gone, build it again'}.`);
    const prog = build.recipe.programs.find((x: Program) => x.name === p.program);
    if (!prog) throw new Error(`Build ${build.id} has no program ${p.program}. It has: ${build.recipe.programs.map((x: Program) => x.name).join(', ')}`);
    return { build, image: build.image, prog };
  };
  type Run = { exitCode: number | null; output: string; crash: Crash | null };
  const placed = (build: NativeBuild, c: Crash | null) => c && { ...c, at: c.at && original(build.altered, c.at), frames: c.frames.map((f) => original(build.altered, f)) };
  const repeat = async (build: NativeBuild, image: string, prog: Program, input: Buffer, times: number, limits: NativeLimits, signal: AbortSignal): Promise<Run[]> => {
    const runs: Run[] = [];
    for (let i = 0; i < times; i++) {
      const r = await sandbox().run(image, prog, input, limits, signal);
      if (signal.aborted) throw new BlockedError('It was stopped.');
      runs.push({ ...r, crash: r.timedOut ? { type: 'timeout', access: null, frames: [], at: null, where: 'unknown' as const, resource: true, key: 'timeout', trace: r.output.slice(-2000) } : placed(build, parseCrash(r.output, r.exitCode)) });
    }
    return runs;
  };
  /** Judges the runs of one input and writes down what they show. The only place a crash becomes a finding. */
  const record = (en: Engine, { actor, build, program, input, runs, leadId, roundId, by }: { actor: Actor; build: NativeBuild; program: string; input: Buffer; runs: Run[]; leadId: number | null; roundId: number | null; /** The script that caused it, when no single program did. */ by?: { script: string; files: Files; seconds: number } }) => {
    const store = en.store;
    const v = judgeRuns(runs.map((r) => r.crash));
    const out = runs[0].output.trimEnd();
    if (!v.crash) return { verdict: v.verdict, why: v.why, exitCode: runs[0].exitCode, output: out.slice(-3000), crashId: null, findingId: null, type: null, at: null };
    const changed = changedIn(v.crash);
    // A normal build shows no place. The same input on the build with checks does, and then this is one more proof of that finding.
    const twin = v.verdict === 'unplaced' ? store.listCrashes().find((c) => c.findingId && c.source === build.source && c.verdict === 'reproduced' && c.inputHash === createHash('sha256').update(input).digest('hex')) : undefined;
    if (twin) {
      const crashId = store.addCrash({ author: actorLabel(actor), source: build.source, buildId: build.id, program, input, crash: v.crash, verdict: v.verdict, why: v.why, runs: runs.length, leadId, roundId }), f = store.getFinding(twin.findingId!)!;
      store.setCrashFinding(crashId, f.id);
      store.setFindingEvidence(f.id, { ...(f.evidence as object), normalBuild: { crashId, program, buildId: build.id, says: `The program ${program}, built without checks, ends with ${v.crash.type} in ${runs.length} of ${runs.length} runs of the same input.` } });
      en.changed('findings', 'leads');
      return { verdict: v.verdict, why: `It crashes every time. Kept with finding ${f.id}, which has the same input: a normal build crashes too.`, crashId, findingId: f.id, type: v.crash.type, access: v.crash.access, at: v.crash.at, trace: v.crash.trace };
    }
    const same = store.listCrashes().find((c) => c.key === v.crash!.key && c.source === build.source && c.verdict === 'reproduced');
    const crashId = store.addCrash({ author: actorLabel(actor), source: build.source, buildId: build.id, program, input, crash: v.crash, verdict: v.verdict, why: v.why, runs: runs.length, leadId, roundId });
    let findingId: number | null = same?.findingId ?? null, note = v.why;
    if (v.verdict === 'reproduced' && same?.rejected) note += ` The tester already looked at this one (crash ${same.id}) and rejected it: ${same.rejected}`;
    else if (v.verdict === 'reproduced' && findingId) {
      note += ` It is the same problem as finding ${findingId}.`;
      const f = store.getFinding(findingId), x = f?.evidence as { crashId: number; changedCopy?: string } | undefined;
      // Seen in the code as it is, which is worth more than in a changed copy of it.
      if (f?.status === 'needs_review' && x?.changedCopy && !changed && store.getCrash(x.crashId)?.key === v.crash.key) store.setCrashProof(findingId, titleOf(v.crash), `${v.why}${UNCONFIRMED}`, { ...x, crashId, trace: v.crash.trace, program, buildId: build.id, changedCopy: undefined });
    } else if (v.verdict === 'reproduced') {
      const at = v.crash.at;
      findingId = store.addFinding({
        author: actorLabel(actor), kind: 'crash', status: 'needs_review', leadId, requestIds: [],
        title: titleOf(v.crash),
        proof: `${v.why}${changed ? ` It was seen in ${changed}, which the build changed. The change could be the cause, so replay the same input on the code as it is.` : ''}${by ? ' The report was printed by a script of the agent, which is kept with it.' : ''}${UNCONFIRMED}`,
        evidence: { crashId, trace: v.crash.trace, program, buildId: build.id, ...(by ?? {}), ...(changed ? { changedCopy: changed } : {}) },
      });
      en.placeFinding(findingId, [], leadId, actor);
      // One found without an area still gets its place in the code, so it can be dug into.
      if (!leadId && at) { const id = store.getFinding(findingId)?.leadId; if (id) store.addArea({ leadId: id, source: build.source, file: at.file!.replace(/^\/src\//, ''), fn: at.fn.replace(/\(.*$/, ''), reach: '', priority: 'high' }); }
    }
    if (findingId) store.setCrashFinding(crashId, findingId);
    en.changed('findings', 'access', 'leads');
    return { verdict: v.verdict, why: note, crashId, findingId, type: v.crash.type, access: v.crash.access, at: v.crash.at, trace: v.crash.trace };
  };
  const areaResult = (en: Engine, leadId: number | null | undefined) => { const a = leadId ? areasOf(en).find((x) => x.id === leadId) : undefined; return a ? { area: { id: a.id, title: a.title, function: a.fn, file: a.file, reached: a.reached, crashedIn: a.crashedIn } } : {}; };

  /** Gives a grouped crash, and every other one with the same key, a finding of its own again. One that was never counted gets none. */
  const apart = (en: Engine, actor: Actor, c: NativeCrash, title: string): number | null => {
    const store = en.store, mine = store.listCrashes().filter((x) => x.findingId === c.findingId && x.key === c.key && x.source === c.source).map((x) => x.id);
    if (c.verdict !== 'reproduced') { store.setCrashFinding(c.id, null); return null; }
    const id = store.addFinding({ author: c.author, kind: 'crash', status: 'needs_review', leadId: c.leadId, requestIds: [], title, proof: `${c.why}${UNCONFIRMED}`, evidence: { crashId: c.id, trace: c.trace, program: c.program, buildId: c.buildId, ...(c.at?.copy ? { changedCopy: c.at.copy } : {}) } });
    en.placeFinding(id, [], c.leadId, actor);
    for (const x of mine) store.setCrashFinding(x, id);
    return id;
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
      return en.compute(`replay of ${p.program}`, ((p.runs + 1) * en.nativeLimits.replaySeconds) / 60, async (signal, limits) => {
        if (!(await sandbox().hasImage(image))) throw new Error(`The image of build ${build.id} is gone. Build it again.`);
        const runs = await repeat(build, image, prog, input, p.runs, limits, signal);
        // An input that crashes ends the program before it can say what it reached.
        const reached = !runs.some((r) => r.crash) && prog.args.join(' ') === '{input}' && FUZZER_RAN.test(runs[0].output) ? await sandbox().reach(image, prog, input, limits, signal).catch(() => null) : null;
        return () => {
          if (reached) en.store.addReached(build.source, reachedIn(build.altered, reached));
          const roundId = roundFor(en, actor, ctx.leadId, reason); if (roundId) en.store.countReplay(roundId); const result = record(en, { actor, build, program: p.program, input, runs, leadId: ctx.leadId, roundId }); return { result: { ...result, ...areaResult(en, ctx.leadId) }, detail: result.crashId ? `crash ${result.crashId}` : undefined }; };
      }).then((done) => done());
    },
  });

  e.define({
    name: 'native.script', tool: 'native', effect: 'compute', hidden: noSource,
    schema: z.object({
      script: z.string().min(1).max(200_000).describe('A bash script. It starts in a folder with your files. Python 3, clang and what the build installed are there. /tmp is writable, /src is not: copy what you want to change. What it leaves in /tmp/out is given back.'),
      files: z.array(scriptFile).max(50).default([]),
      buildId: z.number().int().optional().describe('Default: the latest build that worked.'), source: z.string().optional(),
      seconds: z.number().int().min(1).max(900).default(60),
      crash: z.boolean().default(false).describe('Record the crash it causes, for a server or anything else that takes more than one input. The script has to print the crash report of the memory checker, and runs 3 times.'),
      tag: z.string().max(40).optional().describe('Leave this out.'), whole: z.boolean().default(false).describe('Leave this out.'),
      shows: z.object({ title: z.string().trim().min(8).max(160).describe('The problem, as a finding is titled.'), text: z.string().trim().min(4).max(300).describe('Words the script prints only when the problem is there, written by the program under test where possible.'), why: z.string().trim().min(10).max(2000).describe('What is wrong, with file and line, how outside input gets there, and what the control does differently.') }).optional().describe('Record a problem that is not a crash as a finding. The script then runs 3 more times, where the text has to come out every time, and once with DELICTI_CONTROL=1 set, where it must not: have the script leave out the attack then. The finding waits for the tester\'s review.'),
    }),
    asIs: ['script', 'files'],
    description: 'Run a script of your own in a clean container that holds what a build made, with no way out. For programs that talk to each other it has the addresses 10.9.0.1 to 10.9.0.4 and fd00::1 to fd00::4 with multicast, so a server, a client and an attacker can each be a host of their own. The quickest way to try many inputs or many suspicions in one go: make the inputs in Python, run the programs on each, print what happened. It can also compile a small program against the built library. An input that crashed is recorded with native.replay. Any other problem it proves, such as a skipped check or a secret handed out, is recorded with `shows`, and a crash of a server with `crash`. `import delicti_live` gives Python scripts help with servers: Server starts one and waits for its port, limits measures whether something small makes it hold more and more.',
    run: (en, p, actor, reason, ctx) => {
      const build = p.buildId ? en.store.getBuild(p.buildId) : en.store.listBuilds().find((b) => b.status === 'ok' && b.image && (!p.source || b.source === p.source));
      if (!build?.image || build.status !== 'ok') throw new Error(p.buildId ? `Build ${p.buildId} cannot be used. Build it again.` : 'There is no working build yet. Use native.build first.');
      const image = build.image;
      if (p.shows && p.crash) throw new Error('It is either a crash or something else that `shows` describes.');
      const job = `script ${p.tag ?? Date.now().toString(36)}`;
      return en.compute(job, ((p.shows ? 4 : p.crash ? 3 : 1) * (p.seconds + 15)) / 60, async (signal, limits) => {
        if (!(await sandbox().hasImage(image))) throw new Error(`The image of build ${build.id} is gone. Build it again.`);
        let first = true;
        const files = withLive(p.script, p.files), go = async (control: boolean) => { const x = await sandbox().script(image, `${control ? 'export DELICTI_CONTROL=1\n' : ''}${p.script}`, files, p.seconds, limits, signal, first ? (t) => en.hears(job, t) : undefined); first = false; if (signal.aborted) throw new BlockedError('It was stopped.'); return x; };
        const r = await go(false), said = p.shows?.text;
        let missing = said && !r.output.includes(said) ? (r.exitCode ? `The script ended with exit code ${r.exitCode}: ${lastWords(r.output)}` : r.timedOut ? 'The text did not come out before its time was up.' : 'The text did not come out.') : '', control: typeof r | null = null;
        for (let n = 2; said && !missing && n <= 3; n++) { const x = await go(false); if (!x.output.includes(said)) missing = `The text came out in run 1, but not in run ${n}. That one ended with: ${x.output.trim().slice(-600)}`; }
        const runs: Run[] = p.crash ? [r, ...(parseCrash(r.output, r.exitCode) ? [await go(false), await go(false)] : [])].map((x) => ({ exitCode: x.exitCode, output: x.output, crash: placed(build, parseCrash(x.output, x.exitCode)) })) : [];
        if (said && !missing) { control = await go(true); if (control.output.includes(said)) missing = `The text also came out in the control run, with DELICTI_CONTROL=1, so it does not show the problem. When something grows in both, print how much and compare the amounts, or compare with a server nobody talks to: limits() in delicti_live does both. The control said: ${control.output.trim().slice(-600)}`; else if (!control.output.trim()) missing = 'The control run, with DELICTI_CONTROL=1, printed nothing, so it shows nothing. Have it do the same without the attack, and print what happened.'; }
        return () => {
          let findingId: number | null = null;
          if (p.shows && !missing) findingId = recordShown(en, actor, build, { ...p.shows, script: p.script, files: p.files, seconds: p.seconds, output: r.output, control: control!.output, leadId: ctx.leadId });
          const roundId = roundFor(en, actor, ctx.leadId, reason); if (roundId) en.store.countReplay(roundId);
          const said1 = parseCrash(r.output, null), crashed = p.crash ? record(en, { actor, build, program: 'script:own', input: Buffer.from(JSON.stringify([p.script, ...p.files])), runs, leadId: ctx.leadId, roundId, by: { script: p.script, files: p.files, seconds: p.seconds } }) : null;
          return { result: { ...(crashed ? { crash: { ...crashed, trace: undefined, output: undefined } } : said1 && !p.shows ? { noticed: `It printed a crash report: ${describe(said1.type, said1.access)}${said1.at ? ` in ${said1.at.fn} (${said1.at.file}:${said1.at.line})` : ''}. It is not recorded yet: run the script with crash, or native.replay for a single input.` } : {}), ...(p.shows ? { findingId, recorded: missing ? `Nothing was recorded. ${missing}` : `Finding ${findingId}, needs review.` } : {}), exitCode: r.exitCode, timedOut: r.timedOut, seconds: Number((r.ms / 1000).toFixed(1)), ...(r.output.length > 30_000 && !p.whole ? { leftOut: r.output.length - 30_000 } : {}), output: r.output.length > 30_000 && !p.whole ? `${r.output.slice(0, 15_000)}\n[... ${r.output.length - 30_000} characters left out ...]\n${r.output.slice(-15_000)}` : r.output, files: r.files.map((f) => ({ name: f.name, base64: f.data.toString('base64') })) }, detail: r.timedOut ? `ended after ${p.seconds} seconds` : `exit code ${r.exitCode}` };
        };
      }).then((done) => done());
    },
  });

  e.define({
    name: 'native.shell', tool: 'native', effect: 'compute', hidden: noSource,
    schema: z.object({
      command: z.string().min(1).max(200_000).describe('Bash. It starts in /src.'),
      files: z.array(scriptFile).max(50).default([]).describe('Files to put into /work first.'),
      buildId: z.number().int().optional().describe('Default: the latest build that left something, also one that failed.'), source: z.string().optional(),
      seconds: z.number().int().min(1).max(1800).default(120), fresh: z.boolean().default(false).describe('Throw away what earlier commands changed.'),
      tag: z.string().max(40).optional().describe('Leave this out.'), whole: z.boolean().default(false).describe('Leave this out.'),
    }),
    asIs: ['command', 'files'],
    description: 'Run a command as root in a container that stays between commands, with everything a build left, also one that failed. Here you can do as you like: start the real server in the background, talk to it, change the source, compile again, use gdb, leave notes in /work. It has the addresses 10.9.0.1 to 10.9.0.4 and no way out: packages are installed by a build. Nothing here counts as proof. When something is wrong, show it on a clean build with native.script, native.replay or native.live.',
    run: (en, p) => {
      const build = p.buildId ? en.store.getBuild(p.buildId) : en.store.listBuilds().find((b) => b.image && (!p.source || b.source === p.source));
      if (!build?.image) throw new Error(p.buildId ? `Build ${p.buildId} left nothing to look at. Build it again.` : 'There is no build yet. Use native.build first.');
      const s = sandbox(), image = build.image, job = `shell ${p.tag ?? Date.now().toString(36)}`;
      if (!s.shell) throw new Error('A shell is not available here.');
      return en.compute(job, (p.seconds + 15) / 60, async (signal, limits) => {
        if (!(await s.hasImage(image))) throw new Error(`The image of build ${build.id} is gone. Build it again.`);
        if (p.fresh) await s.closeShells?.(String(build.id));
        const r = await s.shell!(String(build.id), image, p.command, withLive(p.command, p.files), p.seconds, limits, signal, (t) => en.hears(job, t));
        if (signal.aborted) throw new BlockedError('It was stopped.');
        return () => ({ result: { buildId: build.id, ...(r.fresh ? { fresh: true } : {}), exitCode: r.exitCode, timedOut: r.timedOut, seconds: Number((r.ms / 1000).toFixed(1)), output: r.output.length > 30_000 && !p.whole ? `${r.output.slice(0, 15_000)}\n[... ${r.output.length - 30_000} characters left out ...]\n${r.output.slice(-15_000)}` : r.output }, detail: p.command.split('\n')[0].slice(0, 160) });
      }).then((done) => done());
    },
  });

  e.define({
    name: 'native.live', tool: 'native', effect: 'compute', hidden: noSource,
    schema: z.object({
      name: z.string().regex(/^[\w.-]{1,40}$/).describe('What it tests, such as control-port.'), script: z.string().min(1).max(200_000).describe('Python that ends in live.fuzz(...).'),
      files: z.array(scriptFile).max(50).default([]), buildId: z.number().int().optional().describe('Default: the latest build that worked.'), source: z.string().optional(), minutes: z.number().min(0.2).max(60).default(5),
    }),
    asIs: ['script', 'files'],
    description: `Fuzz a real running server through its own protocol. You write a short Python script: how to start it, what a good session looks like, how to send one step. delicti_live does the rest: it changes and reorders sessions, notices a crash, an end, silence, and memory, files, disk or processor time that are not given back, shortens what did it and goes on. With \`real\` it searches in a copy of the source where you corrected what is already known, so it gets past that, and tries each hit on the code as it is. Delicti then plays every hit again in clean containers, and what comes out every time becomes a finding that needs review. Returns an id: follow it with native.fuzzing. The functions are explained in the module: native.script with "python3 -c 'import delicti_live; help(delicti_live)'".`,
    run: (en, p, actor, reason, ctx) => {
      const build = p.buildId ? en.store.getBuild(p.buildId) : en.store.listBuilds().find((b) => b.status === 'ok' && b.image && (!p.source || b.source === p.source));
      if (!build?.image || build.status !== 'ok') throw new Error(p.buildId ? `Build ${p.buildId} cannot be used. Build it again.` : 'There is no working build yet. Use native.build first.');
      if (!/\bdelicti_live\b/.test(p.script)) throw new Error('The script has to import delicti_live and call its fuzz function.');
      if (p.files.reduce((n, f) => n + f.base64.length, 0) > 2_500_000) throw new Error('The files may be 1.8 MB at most, since they are kept with each finding.');
      const store = en.store, image = build.image, program = `live:${p.name}`, seconds = Math.round(p.minutes * 60), roundId = roundFor(en, actor, ctx.leadId, reason);
      const id = store.addFuzz({ author: actorLabel(actor), source: build.source, buildId: build.id, program, minutes: p.minutes, leadId: ctx.leadId, roundId }), job = `fuzzing ${id}`;
      const files: Files = [...p.files, { name: 'live.py', base64: Buffer.from(p.script).toString('base64') }];
      const work = en.compute(job, p.minutes + TRIAGE_MINUTES, async (signal, limits, end) => {
        if (!(await sandbox().hasImage(image))) throw new Error(`The image of build ${build.id} is gone. Build it again.`);
        const go = async (env: string, more: Files, time: number, ...rest: [((t: string) => void)?, AbortSignal?]) => { const script = `${env}\nexec python3 -u live.py`, all = [...files, ...more]; const r = await sandbox().script(image, script, withLive(script, all), time, limits, signal, ...rest); if (signal.aborted) throw new BlockedError('It was stopped.'); return { r, script, all }; };
        let stats = liveStats(''), text = '';
        const { r } = await go(`export DELICTI_SECONDS=${seconds}`, [], seconds + 120, (t) => { en.hears(job, t); text = (text + t).slice(-20_000); const s = liveStats(text); if (s && s.seconds !== stats?.seconds) { stats = s; if (!signal.aborted) { store.fuzzStats(id, s); en.changed('native'); } } }, end);
        stats = liveStats(r.output) ?? stats;
        if (!stats) return () => { store.endFuzz(id, { status: 'failed', why: `It played no session. ${r.output.split('\n').find((l) => l.startsWith(LIVE_MARK))?.slice(0, 300) ?? lastWords(r.output)}`, stats: null, log: r.output, crashIds: [], corpus: [] }); };
        // A script that fell over did not search for as long as it was asked to, and must not look as if it found nothing.
        const fell = r.exitCode && !end.aborted ? `The script ended early with exit code ${r.exitCode}: ${lastWords(r.output)}` : '';
        const until = Date.now() + (TRIAGE_MINUTES - 1) * 60_000, hits = r.files.filter((f) => /^live-\d+\.json$/.test(f.name)).flatMap((f) => { try { return [{ file: { name: f.name, base64: f.data.toString('base64') }, data: f.data, ...(JSON.parse(f.data.toString('utf8')) as { kind: string; key: string; real?: string | null }) }]; } catch { return []; } });
        const crashes: { hit: (typeof hits)[number]; runs: Run[]; script: string; all: Files }[] = [], shown: { hit: (typeof hits)[number]; output: string; control: string; script: string; all: Files }[] = [], lost: string[] = [];
        for (const hit of hits) {
          if (Date.now() > until) { lost.push(`${hit.key} (no time to look)`); continue; }
          const again = (control = '') => go(`${control}export DELICTI_REPLAY=${hit.file.name}`, [hit.file], 90);
          if (hit.kind === 'crash') {
            const all = [await again(), await again(), await again()];
            crashes.push({ hit, script: all[0].script, all: all[0].all, runs: all.map(({ r: x }) => ({ exitCode: x.exitCode, output: x.output, crash: placed(build, parseCrash(x.output, x.exitCode)) })) });
          } else if (LIVE_SHOWN[hit.kind]) {
            const { says } = LIVE_SHOWN[hit.kind], one = await again();
            const good = one.r.output.includes(says) && (await again()).r.output.includes(says) && (await again()).r.output.includes(says), control = good ? (await again('export DELICTI_CONTROL=1\n')).r.output : '';
            if (good && control.trim() && !control.includes(says)) shown.push({ hit, output: one.r.output, control, script: one.script, all: one.all });
            else lost.push(`${hit.key} (${!good ? (hit.real === null ? 'only in the corrected copy' : 'not every time') : 'the control run does the same'})`);
          }
        }
        return () => {
          const results = crashes.map((c) => { const x = record(en, { actor, build, program, input: c.hit.data, runs: c.runs, leadId: ctx.leadId, roundId, by: { script: c.script, files: c.all, seconds: 90 } }); if (x.verdict !== 'reproduced') lost.push(`${c.hit.key} (${c.hit.real === null ? 'only in the corrected copy' : x.verdict})`); return x; });
          const ids = shown.flatMap((x) => { try { return [recordShown(en, actor, build, { title: `${p.name}: a client ${LIVE_SHOWN[x.hit.kind].title}`, text: LIVE_SHOWN[x.hit.kind].says, why: `Found by playing changed sessions against the running server. The session that does it is in ${x.hit.file.name}.`, script: x.script, files: x.all, seconds: 90, output: x.output, control: x.control, leadId: ctx.leadId })]; } catch (err) { lost.push(err instanceof Error ? err.message : String(err)); return []; } });
          const found = [...new Set([...results.flatMap((x) => (x.verdict === 'reproduced' && x.findingId ? [x.findingId] : [])), ...ids])];
          const why = [end.aborted ? 'It was stopped early.' : '', fell, found.length ? `Shown again in clean containers: finding ${found.join(', ')}.` : 'It found nothing that comes out every time. That is not proof that there is nothing.', lost.length ? `Not counted: ${lost.join('; ')}.` : ''].filter(Boolean).join(' ');
          store.endFuzz(id, { status: fell && !found.length ? 'failed' : 'done', why, stats, log: r.output, crashIds: results.flatMap((x) => (x.crashId ? [x.crashId] : [])), corpus: [] });
          en.changed('leads');
        };
      }, true);
      void work.then((done) => done()).catch((err) => {
        try { store.endFuzz(id, { status: 'failed', why: err instanceof Error ? err.message : String(err), stats: null, log: en.outputOf(job).text, crashIds: [], corpus: [] }); } catch { /* closed */ }
      }).finally(() => en.changed('native'));
      return { result: { fuzzId: id, status: 'running', ...(en.jobList.waiting.includes(job) ? { note: `It waits for a place. Running now: ${en.jobList.running.join(', ')}.` } : {}), next: `native.fuzzing with id ${id} and waitSeconds says how it goes` }, detail: job };
    },
  });

  e.define({
    name: 'native.measure', tool: 'native', effect: 'compute', hidden: noSource,
    schema: z.object({
      program: name.describe('The name of a test program from the build.'), buildId: z.number().int().optional().describe('Default: the latest build that worked.'), source: z.string().optional(),
      inputs: z.array(z.object({ name: z.string().max(200), base64: z.string().max(MAX_INPUT * 1.4) })).min(2).max(6).describe('First an ordinary input. Then the ones to compare with it, such as the same thing two and four times as large.'),
    }),
    asIs: ['inputs'],
    description: 'Run inputs and measure how long each takes and how much memory it needs at most. Use it for inputs that make the code work or reserve far more than their size explains: deep or repeated nesting, entities, a count or a length that is believed. An input that uses up its time or memory in 3 of 3 clean runs, while the ordinary first one needs little, becomes a finding that waits for the tester\'s review.',
    run: (en, p, actor, reason, ctx) => {
      const { build, image, prog } = programOf(en, p), store = en.store, inputs = p.inputs.map((x) => ({ name: x.name, data: Buffer.from(x.base64, 'base64') }));
      return en.compute(`measuring ${p.program}`, (3 * inputs.length * (en.nativeLimits.replaySeconds + 5)) / 60, async (signal, limits) => {
        if (!(await sandbox().hasImage(image))) throw new Error(`The image of build ${build.id} is gone. Build it again.`);
        const all: { name: string; data: Buffer; runs: (Measured & { spent: 'time' | 'memory' | null; crash: Crash | null })[] }[] = [];
        for (const i of inputs) {
          const runs = [];
          for (let n = 0; n < 3; n++) {
            const r = await sandbox().measure(image, prog, i.data, limits, signal);
            if (signal.aborted) throw new BlockedError('It was stopped.');
            const crash = parseCrash(r.output, r.exitCode < 0 ? 128 - r.exitCode : r.exitCode);
            runs.push({ ...r, crash, spent: spentOf(r, crash, limits) });
          }
          all.push({ ...i, runs });
        }
        return () => {
          const roundId = roundFor(en, actor, ctx.leadId, reason), top = (r: Measured[], k: 'seconds' | 'peakMb') => Math.max(...r.map((x) => x[k])), base = all[0];
          if (roundId) store.countReplay(roundId);
          const calm = base.runs.every((r) => !r.spent && !r.crash) && top(base.runs, 'seconds') < limits.replaySeconds / 4 && top(base.runs, 'peakMb') < limits.memoryMb / 4;
          const area = ctx.leadId ? store.getArea(ctx.leadId) : null;
          // Without an area nobody said what is measured, so only inputs measured together, or the same one again, count as one problem.
          const used = all.slice(1).filter((x) => x.runs.every((r) => r.spent)).map((x) => createHash('sha256').update(x.data).digest('hex').slice(0, 16));
          const seen = store.listCrashes().filter((c) => c.source === build.source && c.verdict === 'reproduced' && c.key.startsWith('used-up|')).map((c) => c.key.split('|').at(-1)!).find((k) => k.split(',').some((h) => used.includes(h)));
          const causeOf = seen ?? used.join(',');
          const rows = all.map((x, n) => {
            const spent = x.runs[0].spent, row = { name: x.name, bytes: x.data.length, seconds: Number(top(x.runs, 'seconds').toFixed(2)), peakMb: top(x.runs, 'peakMb'), exitCode: x.runs[0].exitCode, usedUp: x.runs.every((r) => r.spent === spent) ? spent : null, crashed: x.runs.some((r) => r.crash && !r.spent) };
            // More input takes longer everywhere. It has to cost far more than its size explains.
            const cost = row.usedUp === 'time' ? row.seconds / Math.max(0.05, top(base.runs, 'seconds')) : row.peakMb / Math.max(30, top(base.runs, 'peakMb'));
            if (!n || !row.usedUp || !calm || cost < 3 * Math.max(1, row.bytes / Math.max(1, base.data.length) / 1000)) return row;
            const what = row.usedUp === 'time' ? `more than ${limits.replaySeconds} seconds` : `all of its ${limits.memoryMb} MB of memory`;
            const why = `${row.bytes.toLocaleString('en')} bytes of input used up ${what} in 3 of 3 clean runs. An ordinary input of ${base.data.length.toLocaleString('en')} bytes took ${top(base.runs, 'seconds').toFixed(2)} seconds and ${top(base.runs, 'peakMb')} MB.`;
            const trace = [...all.map((y) => `${y.name}: ${y.data.length} bytes, ${top(y.runs, 'seconds').toFixed(2)} s, ${top(y.runs, 'peakMb')} MB`), '', x.runs[0].output.trim().slice(-4000)].join('\n');
            const own = x.runs[0].crash, crash: Crash = { type: row.usedUp === 'time' ? 'timeout' : 'out-of-memory', access: null, frames: own?.frames ?? [], at: own?.at ? original(build.altered, own.at) : null, where: own?.where ?? 'unknown', resource: true, key: `used-up|${row.usedUp}|${p.program}|${area ? area.fn ?? area.file : causeOf}`, trace };
            const same = store.listCrashes().find((c) => c.key === crash.key && c.source === build.source && c.verdict === 'reproduced');
            const crashId = store.addCrash({ author: actorLabel(actor), source: build.source, buildId: build.id, program: p.program, input: x.data, crash, verdict: 'reproduced', why, runs: 3, leadId: ctx.leadId, roundId });
            let findingId = same?.findingId ?? null;
            if (!same) {
              findingId = store.addFinding({
                author: actorLabel(actor), kind: 'crash', status: 'needs_review', leadId: ctx.leadId, requestIds: [],
                title: `Small input uses up ${row.usedUp === 'time' ? 'the time' : 'the memory'}: ${area ? `${area.fn ?? ''}${area.fn ? ' in ' : ''}${area.file}` : `test program ${p.program}`}`,
                proof: `${why}${UNCONFIRMED}`, evidence: { crashId, trace, program: p.program, buildId: build.id },
              });
              en.placeFinding(findingId, [], ctx.leadId, actor);
            }
            if (findingId) store.setCrashFinding(crashId, findingId);
            return { ...row, crashId, findingId };
          });
          en.changed('findings', 'access', 'leads');
          return { result: { limits: { seconds: limits.replaySeconds, memoryMb: limits.memoryMb }, inputs: rows, note: calm ? 'Compare the rows with each other. A program built to find memory errors is several times slower and larger than a normal one.' : 'The first input is no ordinary one: it crashed or needed a lot itself, so nothing was recorded. Put a plain valid input first.' }, detail: `${rows.length} inputs measured` };
        };
      }).then((done) => done());
    },
  });

  e.define({
    name: 'native.fuzz', tool: 'native', effect: 'compute', hidden: noSource,
    schema: z.object({
      program: name.describe('The name of a libFuzzer test program from the build: one linked with $FUZZER.'), buildId: z.number().int().optional().describe('Default: the latest build that worked.'), source: z.string().optional(),
      minutes: z.number().min(0.1).max(60).default(5),
      seeds: z.array(z.string().max(400)).max(50).default([]).describe('Files or folders in the source to start from, such as tests/data. Real examples of the format help more than time does.'),
      inputs: z.array(z.string().max(MAX_INPUT * 1.4)).max(500).default([]).describe('Starting inputs that are not in the source, as base64, such as files you made by hand.'),
    }),
    asIs: ['inputs'],
    description: 'Look for inputs that crash a test program, by running it on many changed inputs in a container with no network. Every crash found is replayed in clean containers, as native.replay does, and crashes with the same cause are counted once. A later run on the same program goes on from the inputs this one found. Returns an id at once: follow it with native.fuzzing. It also measures which lines of the project never ran. If the number of places reached stops growing early, the test program or the starting inputs do not get past a check in the code: read it, and improve them.',
    run: (en, p, actor, reason, ctx) => {
      const { build, image, prog } = programOf(en, p);
      const store = en.store, seconds = Math.round(p.minutes * 60);
      const seeds = p.seeds.flatMap((x) => readSeeds(sourceOf(p.source ?? build.source), x));
      seeds.push(...p.inputs.map((x) => Buffer.from(x, 'base64')));
      seeds.push(...store.lastCorpus(build.source, p.program));
      const roundId = roundFor(en, actor, ctx.leadId, reason);
      const id = store.addFuzz({ author: actorLabel(actor), source: build.source, buildId: build.id, program: p.program, minutes: p.minutes, leadId: ctx.leadId, roundId });
      const work = en.compute(`fuzzing ${id}`, p.minutes + TRIAGE_MINUTES, async (signal, limits, end) => {
        if (!(await sandbox().hasImage(image))) throw new Error(`The image of build ${build.id} is gone. Build it again.`);
        const r = await sandbox().fuzz(image, prog, seeds, seconds, limits, signal, (s) => { if (!signal.aborted) { store.fuzzStats(id, s); en.changed('native'); } }, dictionaryFor(en, build.source, ctx.leadId), end);
        if (signal.aborted) throw new BlockedError('It was stopped.');
        if (!r.started) return () => { store.endFuzz(id, { status: 'failed', why: `${p.program} did not run as a fuzzer. Link it with $FUZZER and give it LLVMFuzzerTestOneInput, then read the log.`, stats: r.stats, log: r.log, crashIds: [], corpus: [] }); };
        // What each printed says which are the same. That only picks one of each to replay: it is the clean replay that counts.
        const until = Date.now() + (TRIAGE_MINUTES - 1) * 60_000, groups = new Map<string, Buffer>(), looked = r.crashes.filter((c) => c.output !== null);
        for (const c of looked) { const key = parseCrash(c.output!, null)?.key ?? 'none'; if (!groups.has(key)) groups.set(key, c.input); }
        const judged: { input: Buffer; runs: Run[] }[] = [];
        for (const input of groups.values()) if (Date.now() < until) judged.push({ input, runs: await repeat(build, image, prog, input, 5, limits, signal) });
        return () => {
          const results = judged.map((j) => record(en, { actor, build, program: p.program, ...j, leadId: ctx.leadId, roundId }));
          const good = results.filter((x) => x.verdict === 'reproduced').length, left = r.crashes.length - looked.length + groups.size - judged.length;
          const why = [end.aborted ? 'It was stopped early.' : '', !r.crashes.length ? 'It found no crash. That is not proof that there is none.' : `${r.crashes.length} crashing input${r.crashes.length === 1 ? '' : 's'}, ${good} different crash${good === 1 ? '' : 'es'} reproduced in the project.`,
            left > 0 ? `${left} ${left === 1 ? 'was' : 'were'} not looked at.` : '', r.stats.reached < 10 ? 'It reached very little code, so this says next to nothing. Check the test program and give it starting inputs.' : ''].filter(Boolean).join(' ');
          store.endFuzz(id, { status: 'done', why, stats: r.stats, log: r.log, crashIds: results.flatMap((x) => (x.crashId ? [x.crashId] : [])), corpus: r.corpus, reached: r.reached && reachedIn(build.altered, r.reached) });
          en.changed('leads');
        };
      }, true);
      void work.then((done) => done()).catch((err) => {
        try { store.endFuzz(id, { status: 'failed', why: err instanceof Error ? err.message : String(err), stats: null, log: '', crashIds: [], corpus: [] }); } catch { /* closed */ }
      }).finally(() => en.changed('native'));
      return { result: { fuzzId: id, status: 'running', ...(en.jobList.waiting.includes(`fuzzing ${id}`) ? { note: `It waits for a place. Running now: ${en.jobList.running.join(', ')}.` } : {}), startingInputs: seeds.length, next: `native.fuzzing with id ${id} and waitSeconds says how it goes` }, detail: `fuzzing ${id}` };
    },
  });

  e.define({
    name: 'native.fuzzing', tool: 'native', effect: 'read', hidden: noSource,
    schema: z.object({ id: z.number().int().optional(), waitSeconds: z.number().int().min(0).max(120).default(0).describe('Wait this long for a running one to end.'), logLines: z.number().int().min(0).max(2000).default(0) }),
    description: 'Fuzzing runs, newest first: inputs tried, how fast, places in the code reached, and crashes. With an id: one run, with the crashes that were replayed and, once it ended, `testProgram`: whether the test program was sound, weak or broken, what to mend, and the checks in the code that inputs did not get past (`stuck`). It also says which functions of the project ran in part and which never ran. `area` is the part of the code it was for.',
    run: async (en, p) => {
      if (!p.id) return { result: en.store.listFuzz().map(({ log: _l, ...f }) => f) };
      const until = Date.now() + p.waitSeconds * 1000;
      let f = en.store.getFuzz(p.id);
      while (f?.status === 'running' && Date.now() < until) { await new Promise((r) => setTimeout(r, 300)); f = en.store.getFuzz(p.id); }
      if (!f) throw new Error(`No fuzzing run ${p.id}`);
      const ran = f.status === 'done' ? (en.store.reachedBy(f.source, f.id)[0] ?? []) : [];
      const { log, ...rest } = f, lines = p.logLines || (f.status === 'failed' ? 40 : 0);
      return { result: { ...rest, crashes: f.crashIds.map((id) => en.store.getCrash(id)!).map((c) => ({ id: c.id, type: c.type, access: c.access, at: c.at, verdict: c.verdict, why: c.why, findingId: c.findingId })), ...(f.status !== 'running' ? { testProgram: (({ verdict, mend, good, stuck }) => ({ verdict, mend, good, stuck }))(gradeRun(en, f, ran.length ? ran : undefined)) } : {}), ...(ran.length ? { functions: reachedList(ran) } : {}), ...(f.status === 'done' ? areaResult(en, f.leadId) : {}), ...(lines ? { log: log.trimEnd().split('\n').slice(-lines).join('\n') } : {}) } };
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
    name: 'native.sameCause', tool: 'native', effect: 'compute', hidden: noSource,
    schema: z.object({
      findingId: z.number().int().describe('The finding to keep: the one that shows the cause best.'),
      findings: z.array(z.number().int()).max(50).default([]).describe('Crash findings nobody reviewed yet that have the same cause.'),
      crashes: z.array(z.number().int()).max(50).default([]).describe('Crashes without a finding, such as one of a normal build that shows no place.'),
      why: z.string().min(1).max(2000).describe('What makes it the same mistake, with file and line.'),
      fixedProgram: name.optional().describe('A test program that is the same as the one that crashed, but with the fix for this one cause and nothing else. The input of every one of them is run on it, and none may crash.'), buildId: z.number().int().optional(),
    }),
    description: 'Put crashes that come from one mistake under one finding. Give `fixedProgram` when you built one with the fix: then Delicti checks that the fix stops them all. This confirms nothing. The tester sees what was grouped and can take it apart.',
    run: async (en, p, actor) => {
      const store = en.store, keep = store.getFinding(p.findingId);
      if (!keep || keep.kind !== 'crash') throw new Error(`Finding ${p.findingId} is not a crash.`);
      const all = store.listCrashes(), others = [...new Set(p.findings)].filter((id) => id !== keep.id).map((id) => { const f = store.getFinding(id); if (!f || f.kind !== 'crash') throw new Error(`Finding ${id} is not a crash.`); if (f.status !== 'needs_review') throw new BlockedError(`Finding ${id} was already reviewed.`); return f; });
      const loose = [...new Set(p.crashes)].map((id) => { const c = store.getCrash(id); if (!c) throw new Error(`No crash ${id}`); if (c.findingId) throw new Error(`Crash ${id} belongs to finding ${c.findingId}. Name the finding.`); if (c.rejected) throw new BlockedError(`The tester rejected crash ${id}: ${c.rejected}`); return c; });
      if (!others.length && !loose.length) throw new Error('Name at least one other finding or crash.');
      const main = store.getCrash((keep.evidence as { crashId: number }).crashId)!, shown = others.map((f) => store.getCrash((f.evidence as { crashId: number }).crashId)!), older = others.flatMap((f) => (f.evidence as { sameCause?: SameCause[] }).sameCause ?? []);
      const finish = (checked: string) => {
        // The tester may have decided on one of them while the check ran.
        if (!store.getFinding(keep.id) || others.some((f) => store.getFinding(f.id)?.status !== 'needs_review')) throw new BlockedError('One of these was reviewed meanwhile. Look at the findings again.');
        const now = store.getFinding(keep.id)!, x = now.evidence as { sameCause?: SameCause[] };
        const add = [...shown.map((c, i) => ({ crashId: c.id, title: others[i].title, why: p.why, checked })), ...loose.map((c) => ({ crashId: c.id, title: `${describe(c.type, c.access)}, ${c.verdict}`, why: p.why, checked }))];
        store.setFindingEvidence(keep.id, { ...x, sameCause: [...(x.sameCause ?? []), ...add, ...older] });
        const ids = new Set(others.map((f) => f.id)), leads = others.map((f) => f.leadId);
        store.moveCrashes([...all.filter((c) => c.findingId && ids.has(c.findingId)), ...loose].map((c) => c.id), keep.id);
        // An area that was only made to hold one of them has nothing left to research.
        for (const l of leads) if (l && l !== keep.leadId && store.getArea(l) && !store.listRounds(l).length && !store.listFindings().some((f) => f.leadId === l)) { const why = `Same cause as finding ${keep.id}: ${p.why}`; closeArea(en, actor, l, why); store.saveLead({ ...store.getLead(l)!, stopReason: why }); }
        en.changed('findings', 'access', 'leads');
        return { result: { findingId: keep.id, crashes: add.map((a) => a.crashId), checked }, detail: `finding ${keep.id}` };
      };
      if (!p.fixedProgram) return finish('Not checked by running a fix.');
      const { build, image, prog } = programOf(en, { buildId: p.buildId, source: main.source, program: p.fixedProgram });
      // An input means something only to the program it was made for, so all of them have to come from one.
      const sets = [keep, ...others].map((f) => all.filter((c) => c.findingId === f.id && c.verdict === 'reproduced')).concat(loose.map((c) => [c]));
      const from = [...new Set(sets.flat().map((c) => c.program))].find((x) => sets.every((s) => s.some((c) => c.program === x)));
      if (from && BY_SCRIPT.test(from)) throw new Error('These crashes come from a script that drives a server, so a fix is checked by running that script against the fixed build. Group them without fixedProgram.');
      if (!from) throw new Error('These crashes come from different test programs, and the input of one means nothing to another. Replay the inputs on one program first, or group them without fixedProgram.');
      const inputs = sets.map((s) => s.find((c) => c.program === from)!);
      return en.compute(`check of the fix in ${prog.name}`, (inputs.length * 3 * en.nativeLimits.replaySeconds) / 60, async (signal, limits) => {
        if (!(await sandbox().hasImage(image))) throw new Error(`The image of build ${build.id} is gone. Build it again.`);
        for (const c of inputs) if ((await repeat(build, image, prog, store.crashInput(c.id), 3, limits, signal)).some((r) => r.crash)) throw new Error(`Crash ${c.id} still happens in ${prog.name}, so that fix does not stop them all. Nothing was grouped.`);
        return () => finish(`Its input, made for ${from}, no longer crashes in ${prog.name} of build ${build.id}, which the agent says holds only the fix for this cause.`);
      }).then((done) => done());
    },
  });

  e.define({
    name: 'native.split', tool: 'native', effect: 'setting', testerOnly: true, schema: z.object({ crashId: z.number().int() }),
    description: 'Take a crash out of the finding it was put under as having the same cause. It becomes a finding of its own again. Tester only.',
    run: (en, p, actor) => {
      const c = en.store.getCrash(p.crashId), f = c?.findingId ? en.store.getFinding(c.findingId) : null, x = f?.evidence as { sameCause?: SameCause[] } | undefined, was = x?.sameCause?.find((s) => s.crashId === p.crashId);
      if (!c || !f || !was) throw new Error(`Crash ${p.crashId} was not put under another finding.`);
      en.store.setFindingEvidence(f.id, { ...x, sameCause: x!.sameCause!.filter((s) => s !== was) });
      const findingId = apart(en, actor, c, was.title);
      en.changed('findings', 'access', 'leads');
      return { result: { findingId } };
    },
  });

  e.define({
    name: 'native.review', tool: 'native', effect: 'setting', testerOnly: true,
    schema: z.discriminatedUnion('decision', [
      z.object({ findingId: z.number().int(), decision: z.literal('confirm'), inputReachesIt: z.literal(true), programIsCorrect: z.literal(true), severity: z.enum(SEVERITIES).optional(), note: z.string().max(4000).default('') }),
      z.object({ findingId: z.number().int(), decision: z.literal('reject'), note: z.string().min(1).max(4000) }),
    ]),
    description: 'The tester confirms a reproduced crash, after checking that real outside input can reach it and that the test program uses the code correctly, or rejects it. Tester only.',
    run: (en, p, actor) => {
      const f = en.store.getFinding(p.findingId);
      if (!f || (f.kind !== 'crash' && f.kind !== 'shown')) throw new Error(`Finding ${p.findingId} is neither a crash nor shown by a script.`);
      if (f.status === 'confirmed') throw new Error('That one is already confirmed.');
      if (f.kind === 'shown') {
        if (p.decision === 'confirm') en.store.confirmCrash(f.id, `${f.proof.replace(SHOWN_UNCONFIRMED, '')} The tester checked that real outside input can reach it, and that the script uses the code correctly.${p.note ? ` ${p.note}` : ''}`, { ...(f.evidence as object), ...(p.severity ? { severity: p.severity } : {}), byTester: true, review: { ts: Date.now(), note: p.note } });
        else { en.store.kvSet('rejectedShown', [...en.store.kvGet<{ key: string; why: string }[]>('rejectedShown', []), { key: shownKey((f.evidence as Shown).title), why: p.note }]); en.store.dropShown(f.id); }
        en.changed('findings', 'access', 'leads');
        return {};
      }
      const seen = en.store.getCrash((f.evidence as { crashId: number }).crashId);
      if (p.decision === 'confirm') en.store.confirmCrash(f.id, `${seen?.why ?? ''} The tester checked that real outside input can reach it, and that the test program uses the code correctly.${p.note ? ` ${p.note}` : ''}`.trim(), { ...(f.evidence as object), ...(p.severity ? { severity: p.severity } : {}), byTester: true, review: { ts: Date.now(), note: p.note } });
      else {
        // Only this one was judged. What the agent put under it stands on its own again.
        for (const s of (f.evidence as { sameCause?: SameCause[] }).sameCause ?? []) apart(en, actor, en.store.getCrash(s.crashId)!, s.title);
        en.store.rejectCrash(f.id, p.note);
      }
      en.changed('findings', 'access', 'leads');
      return {};
    },
  });

  e.define({
    name: 'native.stop', tool: 'native', effect: 'draft', hidden: noSource,
    schema: z.object({ fuzzId: z.number().int().optional(), buildId: z.number().int().optional() }),
    description: 'Stop one fuzzing run or one build, such as a run that no longer reaches anything new. A stopped fuzzing run still hands over what it found, which takes up to two minutes.',
    run: (en, p) => {
      if ((p.fuzzId === undefined) === (p.buildId === undefined)) throw new Error('Name one: fuzzId or buildId.');
      const what = p.fuzzId !== undefined ? `fuzzing ${p.fuzzId}` : `build ${p.buildId}`;
      if (!en.stopJob(what)) throw new Error(`${what[0].toUpperCase()}${what.slice(1)} is not running.`);
      return { detail: what };
    },
  });
  e.define({
    name: 'native.limits', tool: 'native', effect: 'read', hidden: noSource, schema: z.object({}),
    description: 'What building and running code may use in this project, and how many minutes were used so far.',
    run: (en) => ({ result: { ...en.nativeLimits, usedMinutes: Math.round(en.store.kvGet('native.usedMinutes', 0) * 10) / 10, lookUpOnline: en.store.kvGet('recon.online', true) } }),
  });

  e.define({
    name: 'native.setLimits', tool: 'native', effect: 'setting', testerOnly: true,
    schema: z.object({
      memoryMb: z.number().int().min(128).max(65_536), cpus: z.number().min(0.25).max(64), diskMb: z.number().int().min(200).max(200_000),
      buildMinutes: z.number().min(0.1).max(240), replaySeconds: z.number().min(1).max(600), totalMinutes: z.number().min(1).max(10_000), parallel: z.number().int().min(1).max(16),
    }).partial(),
    description: 'What building and replaying may use. Tester only.',
    run: (en, p) => { en.store.kvSet('native.limits', { ...en.nativeLimits, ...p }); en.changed('settings'); return { result: en.nativeLimits }; },
  });
}

export const describe = (type: string, access: string | null) => {
  const plain: Record<string, string> = { 'heap-buffer-overflow': 'Heap buffer overflow', 'stack-buffer-overflow': 'Stack buffer overflow', 'global-buffer-overflow': 'Global buffer overflow', 'heap-use-after-free': 'Use after free', 'attempting-double-free': 'Double free', attempting: 'Bad free', 'stack-overflow': 'Stack overflow', SEGV: 'Invalid memory access', ABRT: 'Abort', 'signal ABRT': 'Abort' };
  return `${plain[type] ?? type.replace(/-/g, ' ')}${access ? ` (${access})` : ''}`;
};

/** The last line in which the live module says how it goes. */
export function liveStats(text: string): FuzzStats | null {
  const line = text.split('\n').findLast((l) => l.startsWith(`${LIVE_MARK} {`) && l.endsWith('}'));
  if (!line) return null;
  try { const s = JSON.parse(line.slice(LIVE_MARK.length)); return { runs: s.sessions, perSecond: Math.round((s.sessions / Math.max(1, s.seconds)) * 10) / 10, reached: s.kinds, inputs: s.steps, crashes: s.hits, seconds: s.seconds, answers: s.answers, seen: s.seen, starts: s.starts }; } catch { return null; }
}

/** What a run ran out of, if anything. */
const spentOf = (r: Measured, crash: Crash | null, l: NativeLimits): 'time' | 'memory' | null => (r.timedOut || crash?.type === 'timeout' ? 'time' : /^(out-of-memory|allocation-size-too-big|calloc-overflow)$/.test(crash?.type ?? '') || (r.exitCode === -9 && r.peakMb > l.memoryMb / 2) || r.peakMb >= l.memoryMb * 0.9 ? 'memory' : null);
const SHOWN_UNCONFIRMED = ' Not confirmed: somebody has to read the script, and check that real outside input can reach this and that the script uses the code correctly.';
/** A problem that is not a crash, as a script of the agent showed it. */
export interface Shown { title: string; text: string; script: string; files: { name: string; base64: string }[]; seconds: number; buildId: number; trace: string; control: string }
const shownKey = (title: string) => title.toLowerCase().replace(/\W+/g, ' ').trim();
const ends = (s: string, n = 6000) => (s.length > n ? `${s.slice(0, n / 2)}\n[...]\n${s.slice(-n / 2)}` : s);
/** The same title again replaces the older one, as long as nobody reviewed it. */
function recordShown(en: Engine, actor: Actor, build: NativeBuild, p: { title: string; text: string; why: string; script: string; files: Shown['files']; seconds: number; output: string; control: string; leadId: number | null }): number {
  const no = en.store.kvGet<{ key: string; why: string }[]>('rejectedShown', []).find((x) => x.key === shownKey(p.title));
  if (no) throw new BlockedError(`The tester already looked at this one and rejected it: ${no.why}`);
  if (p.files.reduce((n, f) => n + f.base64.length, 0) > 2_800_000) throw new Error('To record this, the files with the script may be 2 MB at most, since they are kept with the finding.');
  const evidence: Shown = { title: p.title, text: p.text, script: p.script, files: p.files, seconds: p.seconds, buildId: build.id, trace: ends(p.output), control: ends(p.control) };
  const proof = `A script of the agent printed "${p.text}" in 3 of 3 clean runs, and not in a control run without the attack.${SHOWN_UNCONFIRMED}`, title = p.title;
  const same = en.store.listFindings().find((f) => f.kind === 'shown' && shownKey((f.evidence as Shown).title) === shownKey(title));
  if (same?.status === 'confirmed') return same.id;
  const id = same?.id ?? en.store.addFinding({ author: actorLabel(actor), kind: 'shown', status: 'needs_review', leadId: p.leadId, requestIds: [], title, proof, evidence });
  if (same) en.store.setFindingEvidence(id, { ...(same.evidence as object), ...evidence });
  else en.placeFinding(id, [], p.leadId, actor);
  en.store.setFindingOpinion(id, `${actorLabel(actor)}: ${p.why}`);
  en.changed('findings', 'access', 'leads');
  return id;
}
const UNCONFIRMED = ' Not confirmed: somebody has to check that real outside input can reach it, and that the test program uses the code correctly.';
const titleOf = (c: Crash) => (!c.at && c.inLibrary ? `${describe(c.type, c.access)}: ${c.inLibrary.fn.replace(/\(.*$/, '')} in the library ${c.inLibrary.lib}` : `${describe(c.type, c.access)}${c.said ? `, "${c.said.slice(0, 60)}"` : ''}: ${c.at!.fn.replace(/\(.*$/, '')} in ${c.at!.file!.replace(/^\/src\//, '')}${c.at!.line ? `:${c.at!.line}` : ''}`);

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
