import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import type { Engine } from '../engine.js';
import type { Note } from '../steer.js';
import { ideasOf } from '../ideas.js';
import { briefOf, gradeRun, type Grade } from './workshop.js';
import { maybeKnown, reconOf } from '../recon.js';
import { codeFiles, inside, type SourceRoot } from '../source.js';
import type { CodeArea, NativeFuzz, Round } from '../store.js';
import { actorLabel, BlockedError, type Actor, type Lead } from '../types.js';
import type { Reached } from './sandbox.js';

/** How an agent does low-level research with Delicti. Tool names are the ones agents call. */
export const RESEARCH_GUIDE = `Work the way you would with a plain shell. Read the code, follow what looks wrong, and try it on the real program. Nothing below has an order, and no list has to be filled in.

What you have:
- native_build builds the source in a container with memory checks. Go on from an earlier build with \`from\`, also from one that failed. "plain" in its script makes a normal build next to it.
- native_shell is a shell in what a build left, and it stays between calls: start the server, talk to it, change the source, compile again, use gdb.
- native_live fuzzes a real running server through its own protocol. Correct each bug you find in a copy of the source and search on in that copy, with the unchanged program as \`real\`.
- native_fuzz fuzzes one function with libFuzzer. native_script runs a script in clean containers, with a server, a client and an attacker on 10.9.0.1 to 10.9.0.4.
- recon_run gathers past fixes and open reports, and recon_show looks through them.

How a problem becomes a finding, always on a clean build and never in the shell:
- one input that crashes: native_replay. A crash that takes a server and several messages: native_script with crash.
- anything else, such as a skipped check, data for the wrong one, a server that stops answering or memory that only grows: native_script with shows, or native_measure for one input.
- Say with findings_setOpinion how outside input gets there, how bad it is, what fixes it and whether it is public. Several crashes with one cause: native_sameCause. You never confirm one, the tester does.

If you want to keep notes on a hard function: research_add, research_dig and research_end keep rounds of work, research_brief gathers what a test program for it needs, and ideas_add keeps suspicions. None of them is required.
A test program has to use the library as a real user does, or its crash says nothing. Never put private code into a web search. Say at the end what you did not look at.`;

export interface AreaView extends CodeArea {
  id: number; parentId: number | null; title: string; author: string;
  state: 'not started' | 'working' | 'fuzzing' | 'open' | 'closed';
  rounds: number;
  /** The round that is going on. */
  open: { n: number; question: string } | null;
  /** What Delicti ran for it, from its own records. */
  ran: { fuzzRuns: number; minutes: number; inputs: number; replays: number; crashes: number };
  /** How much of the function, or of the file when no function is named, the best run reached. Null when no run measured it. */
  reached: { covered: number; total: number; unreached: number[]; /** Measured, at least in part, in a file the build changed. */ copy?: boolean } | null;
  /** A crash that has the function in its trace, so it was reached, although how much of it cannot be measured. */
  crashedIn: number | null;
  findings: { id: number; status: string; title: string }[];
  learned: string | null; untried: string | null;
  /** The best test program that ran for it, judged by what was measured. Null when none ran. */
  tested: Grade['verdict'] | null;
  /** Why it may be worth another look. Worked out from what ran, never from what was said about it. */
  again: string[];
}

const bare = (fn: string) => fn.replace(/\(.*$/s, '').split('::').pop()!.trim();
const relative = (file: string) => file.replace(/^\/src\//, '');
const minutesOf = (f: NativeFuzz) => (f.stats?.seconds ?? 0) / 60;
const sources = (e: Engine) => e.store.kvGet<SourceRoot[]>('sources', []);
interface Looked { source: string; path: string; note: string; author: string }

/** The best any run did on each function of a source. */
function reachedIn(e: Engine, source: string): Map<string, Reached> {
  const best = new Map<string, Reached>();
  for (const r of e.store.reachedBy(source)) for (const f of r) {
    const key = `${f.file}\0${f.fn}`, had = best.get(key);
    const more = had ? f.covered / f.total - had.covered / had.total : 1;
    // What was measured in the code as it is comes first when both got as far.
    if (more > 0 || (more === 0 && had!.copy && !f.copy)) best.set(key, f);
  }
  return best;
}

function reachedOf(a: CodeArea, all: Map<string, Reached>): AreaView['reached'] {
  const mine = [...all.values()].filter((f) => relative(f.file) === a.file && (!a.fn || bare(f.fn) === bare(a.fn)));
  if (!mine.length) return null;
  return { covered: mine.reduce((s, f) => s + f.covered, 0), total: mine.reduce((s, f) => s + f.total, 0), unreached: [...new Set(mine.flatMap((f) => f.unreached))].sort((x, y) => x - y).slice(0, 40), ...(mine.some((f) => f.copy) ? { copy: true } : {}) };
}

export const lines = (n: number[], max = 8) => `line${n.length === 1 ? '' : 's'} ${n.slice(0, max).join(', ')}${n.length > max ? ` and ${n.length - max} more` : ''}`;

export function areasOf(e: Engine): AreaView[] {
  const leads = new Map<number, Lead>(e.store.listLeads().map((l) => [l.id, l]));
  const rounds = e.store.listRounds(), fuzz = e.store.listFuzz(5000), crashes = e.store.listCrashes(), findings = e.store.listFindings();
  const reached = new Map<string, Map<string, Reached>>();
  return e.store.listAreas().filter((a) => leads.has(a.leadId)).map((a) => {
    const lead = leads.get(a.leadId)!, mine = rounds.filter((r) => r.leadId === a.leadId), runs = fuzz.filter((f) => f.leadId === a.leadId);
    if (!reached.has(a.source)) reached.set(a.source, reachedIn(e, a.source));
    const all = reached.get(a.source)!, got = reachedOf(a, all);
    const open = mine.find((r) => r.ended === null) ?? null, ended = mine.filter((r) => r.ended !== null), last = ended.at(-1);
    const worked = runs.filter((f) => f.status === 'done'), replays = mine.reduce((s, r) => s + r.replays, 0);
    const state: AreaView['state'] = runs.some((f) => f.status === 'running') ? 'fuzzing' : open ? 'working' : lead.stopReason !== null ? 'closed' : mine.length ? 'open' : 'not started';
    const own = crashes.filter((c) => c.leadId === a.leadId), named = a.fn ? bare(a.fn) : null;
    const crashedIn = crashes.find((c) => c.source === a.source && (named ? c.trace.split('\n').some((l) => { const m = /^\s*#\d+ 0x[0-9a-f]+ in (.+) \/src\//.exec(l); return !!m && bare(m[1]) === named; }) : c.at?.file === `/src/${a.file}`))?.id ?? null;
    const again: string[] = [], grades = runs.filter((f) => f.status !== 'running').slice(0, 30).map((f) => gradeRun(e, f)), tested = (['sound', 'weak', 'broken'] as const).find((v) => grades.some((g) => g.verdict === v)) ?? null;
    if (state === 'open' || state === 'closed') {
      const latest = runs[0], s = latest?.stats, what = a.fn ? bare(a.fn) : a.file;
      if (!worked.length && !replays) again.push(latest ? `its fuzzing never ran: ${latest.why.split('. ')[0]}` : 'it was read, but nothing was run');
      else if (worked.some((f) => !f.program.startsWith('live:')) && !got && all.size && !crashedIn) again.push(`no test program contains ${what}`);
      else if (got && !got.covered && !crashedIn) again.push(own.length ? `no input that ended normally reached ${what}. What a crashing input reaches cannot be measured` : `no input ever reached ${what}`);
      else if (got?.covered && got.covered < got.total * 0.6) again.push(`only ${got.covered} of ${got.total} parts of ${what} were reached. Not reached: ${lines(got.unreached)}`);
      if (latest?.status === 'done' && s?.lastGain !== undefined && s.seconds >= 30 && s.lastGain > s.seconds * 0.8) again.push(`fuzzing still reached new code when its ${Math.max(1, Math.round(minutesOf(latest)))} minutes ended`);
      if (tested === 'broken' && !again.length && !crashedIn) again.push(`no test program for it was sound: ${grades[0].mend[0]}`);
      const odd = own.filter((c) => c.verdict !== 'reproduced' && !c.findingId);
      // Next to a crash that did reproduce here, one more that did not is most likely the same thing.
      if (odd.length && !own.some((c) => c.findingId)) again.push(`crash ${odd[0].id} was not counted (${odd[0].verdict})`);
    }
    return {
      ...a, id: lead.id, parentId: lead.parentId, title: lead.title, author: lead.author, state, rounds: mine.length, open: open && { n: open.n, question: open.question },
      ran: { fuzzRuns: worked.length, minutes: Math.round(worked.reduce((s, f) => s + minutesOf(f), 0) * 10) / 10, inputs: worked.reduce((s, f) => s + (f.stats?.runs ?? 0), 0), replays, crashes: own.length },
      reached: got, crashedIn, tested, findings: findings.filter((f) => f.leadId === a.leadId).map((f) => ({ id: f.id, status: f.status, title: f.title })),
      learned: last?.learned ?? null, untried: last?.untried ?? null, again,
    };
  });
}

/** Source files that no area, round or note covers. Headers only count in a project that has nothing else. */
export function filesOf(e: Engine): { total: number; left: { source: string; file: string }[] } {
  const looked = e.store.kvGet<Looked[]>('research.looked', []), areas = e.store.listAreas(), rounds = e.store.listRounds();
  let total = 0;
  const left: { source: string; file: string }[] = [];
  for (const s of sources(e)) {
    let all: string[];
    // The folder may have been moved or deleted since it was added.
    try { all = codeFiles(s); } catch { continue; }
    // Examples and tests are not what ships. A project that is nothing else is still looked at.
    const ships = all.filter((f) => !/(^|\/)(examples?|samples?|tests?|benchmarks?|docs?|documentation)\//i.test(f)), own = ships.length ? ships : all;
    const code = own.filter((f) => !/\.(h|hh|hpp|hxx)$/i.test(f)), list = code.length ? code : own;
    const mine = areas.filter((a) => a.source === s.name), ids = new Set(mine.map((a) => a.leadId));
    const seen = new Set([...mine.map((a) => a.file), ...rounds.filter((r) => ids.has(r.leadId)).flatMap((r) => r.read.map((x) => x.replace(/:[^/:]*$/, '')))]);
    const noted = looked.filter((l) => l.source === s.name).map((l) => l.path);
    // Whoever wrote a suspicion about a file has read it.
    for (const i of ideasOf(e)) seen.add(i.where.trim().replace(/\\/g, '/').replace(/:.*$/, ''));
    total += list.length;
    for (const file of list) if (!seen.has(file) && !noted.some((n) => n === '' || file === n || file.startsWith(`${n}/`))) left.push({ source: s.name, file });
  }
  return { total, left };
}

/** What a run of low-level research still has to do, or null when it was not started or nothing is left. */
export function unfinishedResearch(e: Engine): { short: string[]; tell: string } | null {
  const areas = areasOf(e);
  if (!areas.length) return null;
  const idle = areas.filter((a) => a.state === 'not started'), going = areas.filter((a) => a.state === 'working' || a.state === 'fuzzing'), undecided = areas.filter((a) => a.state === 'open');
  const bare = e.store.kvGet<SourceRoot[]>('sources', []).filter((s) => !reconOf(e, s.name));
  const crashed = e.store.listFindings().filter((f) => f.kind === 'crash'), unsaid = crashed.filter((f) => !(f.evidence as { agent?: { known?: unknown } }).agent?.known);
  const name = (a: AreaView) => `area ${a.id} (${a.title})`;
  const n = (list: unknown[], one: string) => `${list.length} ${one}${list.length === 1 ? '' : 's'}`;
  const short = [idle.length ? `${n(idle, 'code area')} not started` : '', going.length ? `${n(going, 'round')} not ended` : '', undecided.length ? `${n(undecided, 'code area')} neither closed nor finished` : '', unsaid.length ? `${n(unsaid, 'crash finding')} not checked against known bugs` : '', bare.length ? 'past problems not looked up' : ''].filter(Boolean);
  if (!short.length) return null;
  return { short, tell: [
    bare.length ? 'Gather what is already known about this project with recon_run.' : '',
    going.length ? `End the open round on ${going.map(name).join(', ')} with research_end.` : '',
    idle.length ? `Not started: ${idle.slice(0, 20).map(name).join(', ')}.` : '',
    undecided.length ? `Dig again with research_dig, or close with research_end: ${undecided.slice(0, 20).map(name).join(', ')}.` : '',
    unsaid.length ? `Say with findings_setOpinion whether these are already known: finding ${unsaid.map((f) => { const m = maybeKnown(e, f); return `${f.id}${m.length ? ` (compare with ${m.slice(0, 3).map((x) => `${x.ref}, ${x.state}: ${x.title.slice(0, 80)}`).join('; ')})` : ''}`; }).join(', ')}.` : '',
  ].filter(Boolean).join(' ') };
}

/** The round that work on an area belongs to. Work that starts without one opens it, so that nothing that ran is missing from the history. */
export function roundFor(e: Engine, actor: Actor, leadId: number | null | undefined, question: string | null): number | null {
  if (!leadId || !e.store.getArea(leadId)) return null;
  return (e.store.openRound(leadId) ?? startRound(e, actor, leadId, question || 'Not said')).id;
}
function startRound(e: Engine, actor: Actor, leadId: number, question: string): Round {
  const lead = e.store.getLead(leadId)!;
  // Why it was closed stays in the round that closed it.
  if (lead.stopReason !== null) e.store.saveLead({ ...lead, stopReason: null });
  return e.store.addRound({ leadId, author: actorLabel(actor), question });
}
/** Closing an area from anywhere else, such as the app, leaves a round behind that says why. */
export function closeArea(e: Engine, actor: Actor, leadId: number, why: string) {
  const r = e.store.openRound(leadId) ?? startRound(e, actor, leadId, 'Closed without more work');
  e.store.endRound(r.id, { read: [], learned: why, untried: '', closed: true });
}

const place = z.string().min(1).max(400);
export function registerResearch(e: Engine) {
  const none = () => !sources(e).length;
  const sourceOf = (n?: string) => {
    const all = sources(e), s = n ? all.find((x) => x.name === n) : all.length === 1 ? all[0] : undefined;
    if (!s) throw new Error(all.length ? `Say which source: ${all.map((x) => x.name).join(', ')}` : 'There is no source code in this project. The tester adds it.');
    return s;
  };
  /** The path as the source has it, checked to exist. */
  const pathIn = (s: SourceRoot, p: string) => path.relative(fs.realpathSync(s.path), inside(s, p.replaceAll('\\', '/'))).split(path.sep).join('/');
  const areaOf = (id: number) => { const a = e.store.getArea(id); if (!a) throw new Error(`There is no area ${id}. research_map lists them.`); return a; };

  e.define({
    name: 'research.guide', tool: 'agent', effect: 'read', hidden: none, schema: z.object({}),
    description: 'How to research C and C++ code for memory errors with Delicti. Read it before you start.',
    run: () => ({ result: { guide: RESEARCH_GUIDE } }),
  });
  e.define({
    name: 'research.map', tool: 'agent', effect: 'read', hidden: none, schema: z.object({}),
    description: 'Every area of the code picked for research: its state, what ran, how much of it was reached, what was learned, and why it may be worth another look (`again`). Also the source files nobody has looked at.',
    run: (e) => { const f = filesOf(e); return { result: { areas: areasOf(e), files: { total: f.total, left: f.left.length, notLookedAt: f.left.slice(0, 200) }, next: unfinishedResearch(e)?.tell ?? null } }; },
  });
  e.define({
    name: 'research.show', tool: 'agent', effect: 'read', hidden: none, schema: z.object({ id: z.number().int() }),
    description: 'One area with every round on it: the question, what was read, what ran and what it reached, what was learned and what was not tried. Read it before you dig again.',
    run: (e, p) => {
      areaOf(p.id);
      const areas = areasOf(e), area = areas.find((a) => a.id === p.id)!, fuzz = e.store.listFuzz(5000).filter((f) => f.leadId === p.id), crashes = e.store.listCrashes().filter((c) => c.leadId === p.id);
      return { result: {
        area, note: e.store.getLead(p.id)!.note, from: areas.find((a) => a.id === area.parentId) ?? null, branches: areas.filter((a) => a.parentId === p.id).map((a) => ({ id: a.id, title: a.title, state: a.state })),
        rounds: e.store.listRounds(p.id).map((r) => ({
          ...r,
          fuzzing: fuzz.filter((f) => f.roundId === r.id).reverse().map((f) => ({ id: f.id, program: f.program, buildId: f.buildId, status: f.status, why: f.why, stats: f.stats })),
          crashes: crashes.filter((c) => c.roundId === r.id).reverse().map((c) => ({ id: c.id, type: c.type, at: c.at, verdict: c.verdict, findingId: c.findingId })),
        })),
      } };
    },
  });
  e.define({
    name: 'research.add', tool: 'agent', effect: 'draft', hidden: none,
    schema: z.object({
      title: z.string().min(1).max(120), source: z.string().optional(),
      file: place.optional().describe('The source file, such as src/parser.c. A branch may leave it out to stay in the same place.'),
      function: z.string().min(1).max(200).optional().describe('The function in that file. How much of it runs is then measured.'),
      reach: z.string().max(1000).default('').describe('How outside input gets there, such as "recv in net.c calls parse_frame with the raw packet". Empty when not known yet.'),
      priority: z.enum(['high', 'medium', 'low']).default('medium'), note: z.string().max(2000).default('').describe('Why it looks risky.'),
      fromId: z.number().int().optional().describe('The area you were working on when you noticed this one.'),
    }),
    description: 'Add an area of the code to research, or branch off an area with `fromId`. Pass its id as `leadId` to native.build, native.fuzz and native.replay.',
    run: (e, p, actor) => {
      const from = p.fromId !== undefined ? areaOf(p.fromId) : null;
      if (!p.file && !from) throw new Error('Say which file it is in.');
      const s = sourceOf(p.source ?? from?.source), file = p.file ? pathIn(s, p.file) : from!.file, fn = p.function ?? (p.file ? null : from!.fn);
      const real = path.join(s.path, file);
      if (!fs.statSync(real).isFile()) throw new Error(`${file} is a folder. Name a file.`);
      if (fn && !fs.readFileSync(real, 'utf8').includes(bare(fn))) throw new Error(`${file} does not mention ${bare(fn)}. Check the file and the function.`);
      const lead = e.store.addLead({ title: p.title, kind: 'lead', parentId: from?.leadId ?? null, note: p.note, author: actorLabel(actor), placedByTester: actor.kind === 'tester' });
      e.store.addArea({ leadId: lead.id, source: s.name, file, fn, reach: p.reach, priority: p.priority });
      e.changed('leads');
      const near = areasOf(e).filter((a) => a.id !== lead.id && a.source === s.name && a.file === file && a.fn === fn).map((a) => a.id);
      return { result: { id: lead.id, title: p.title, file, function: fn, ...(near.length ? { samePlace: near, note: `Area ${near.join(', ')} is on the same code. Read it with research_show before you start.` } : {}) }, detail: `area ${lead.id}: ${p.title}` };
    },
  });
  e.define({
    name: 'research.brief', tool: 'agent', effect: 'read', hidden: none, schema: z.object({ id: z.number().int().describe('The area.') }),
    description: 'Everything needed to write a good test program for an area, gathered from the source: the function, how outside input gets to it, how the project itself calls it, what to set up and free, its types, example inputs, what is known about it, what to watch out for here, and a build recipe to start from. Read it before you write the program.',
    run: (e, p) => { const a = areaOf(p.id); const learned = e.store.kvGet<Note[]>('notes', []).filter((n) => n.leadId === p.id).map((n) => ({ learned: n.learned, changes: n.changes, from: n.from })); return { result: { ...briefOf(e, sourceOf(a.source), a), learned } }; },
  });
  e.define({
    name: 'research.dig', tool: 'agent', effect: 'draft', hidden: none,
    schema: z.object({ id: z.number().int(), question: z.string().min(1).max(500).describe('The one thing this round should find out.') }),
    description: 'Start a new round on an area, also on one that was closed. Everything from earlier rounds is kept, and fuzzing the same test program goes on from the inputs it found. Returns what earlier rounds left untried.',
    run: (e, p, actor) => {
      areaOf(p.id);
      const open = e.store.openRound(p.id);
      if (open) throw new BlockedError(`Round ${open.n} on area ${p.id} is still open: ${open.question} End it with research_end first.`);
      const r = startRound(e, actor, p.id, p.question);
      e.changed('leads');
      const before = e.store.listRounds(p.id).filter((x) => x.id !== r.id);
      return { result: { round: r.n, area: p.id, question: r.question, before: before.map((x) => ({ round: x.n, question: x.question, learned: x.learned, untried: x.untried })), again: areasOf(e).find((a) => a.id === p.id)!.again }, detail: `area ${p.id}, round ${r.n}` };
    },
  });
  e.define({
    name: 'research.end', tool: 'agent', effect: 'draft', hidden: none,
    schema: z.object({
      id: z.number().int().describe('The area.'),
      learned: z.string().min(1).max(3000).describe('What this round showed, with file and line.'),
      untried: z.string().min(1).max(2000).describe('What was not tried, or stopped you. Say "nothing" only if that is true.'),
      read: z.array(place).max(100).default([]).describe('What you read, such as src/parser.c or src/parser.c:40-90.'),
      close: z.boolean().default(false).describe('No more work on this area for now. It can always be opened again.'),
    }),
    description: 'End the open round on an area and write down what came of it. Delicti adds what ran by itself. With `close`, the area is set aside.',
    run: (e, p) => {
      const a = areaOf(p.id), r = e.store.openRound(p.id);
      if (!r) throw new BlockedError(`No round is open on area ${p.id}. Start one with research_dig.`);
      const busy = e.store.listFuzz().find((f) => f.leadId === p.id && f.status === 'running');
      if (busy) throw new BlockedError(`Fuzzing ${busy.id} is still running for this area. Wait for it with native_fuzzing.`);
      const s = sourceOf(a.source), read = p.read.map((x) => { const m = /^(.*?)(:[\d,\s-]+)?$/.exec(x.trim())!; return pathIn(s, m[1]) + (m[2] ?? '').replace(/\s/g, ''); });
      e.store.endRound(r.id, { read, learned: p.learned, untried: p.untried, closed: p.close });
      if (p.close) e.store.saveLead({ ...e.store.getLead(p.id)!, stopReason: p.learned });
      e.changed('leads');
      const v = areasOf(e).find((x) => x.id === p.id)!;
      return { result: { area: p.id, round: r.n, state: v.state, ran: v.ran, reached: v.reached, crashedIn: v.crashedIn, tested: v.tested, again: v.again, ...(p.close && v.tested !== 'sound' && !v.findings.length ? { note: v.tested ? 'It is closed, but no sound test program ran for it. The report says so, and does not count it as tested.' : 'It is closed after reading only. The report says so.' } : {}) }, detail: `area ${p.id}, round ${r.n}` };
    },
  });
  e.define({
    name: 'research.looked', tool: 'agent', effect: 'draft', hidden: none,
    schema: z.object({ paths: z.array(place).min(1).max(200).describe('Files or folders.'), note: z.string().min(1).max(500).describe('Why nothing in them needs research, such as "tests only".'), source: z.string().optional() }),
    description: 'Say that files or whole folders were looked at and hold nothing to research. They leave the list of files nobody has looked at.',
    run: (e, p, actor) => {
      const s = sourceOf(p.source), add = p.paths.map((x) => pathIn(s, x));
      const had = e.store.kvGet<Looked[]>('research.looked', []).filter((l) => l.source !== s.name || !add.includes(l.path));
      e.store.kvSet('research.looked', [...had, ...add.map((x) => ({ source: s.name, path: x, note: p.note, author: actorLabel(actor) }))]);
      e.changed('leads');
      const f = filesOf(e);
      return { result: { left: f.left.length, total: f.total } };
    },
  });
}
