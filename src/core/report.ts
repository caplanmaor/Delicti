import { maybeKnown, reconOf } from './recon.js';
import { notesOf } from './steer.js';
import { createHash } from 'node:crypto';
import { z } from 'zod';
import type { Engine } from './engine.js';
import { BlockedError, type Finding, type RequestRecord } from './types.js';
import { buildReplay, isAuthHeader } from './accessTester.js';
import { signInUser } from './actions3.js';
import { CHECKS, coverageOf, unfinishedWork, type Check } from './coverage.js';
import { CFLAGS } from './native/sandbox.js';
import { areasOf, filesOf, lines } from './native/research.js';
import { wholeScript, type AgentView, type SameCause, type Shown } from './native/actions.js';
import { LIVE, LIVE_FILE } from './native/live.js';
import { rate, SEVERITIES, severityOf, type Severity } from './severity.js';
import { readable } from './zip.js';
import { ideasOf } from './ideas.js';
import { assembledReply, isStream, leakIn, loose, replyText } from './aiPack.js';

export { SEVERITIES, severityOf, type Severity };
interface Extra { agent?: AgentView; sameCause?: SameCause[];  severity?: Severity; notes?: string; retests?: Retest[]; owner?: string; other?: string; markersFound?: string[]; labels?: string[]; also?: string[] }
export interface Retest { ts: number; result: 'still there' | 'fixed' | 'unclear'; why: string; requestIds: number[] }

const KIND: Record<string, string> = { stopped: 'The app can be stopped', idor: 'Broken access control', stored: 'Stored input (stored XSS)', reflection: 'Reflected input (reflected XSS)', redirect: 'Open redirect', exposure: 'Sensitive data exposed', crash: 'Memory error', shown: 'Shown by a script', 'by-hand': 'Verified by the tester', leak: 'Data leak through an assistant (prompt injection)', callback: 'Target contacts a given address (server-side request forgery)', 'prompt-leak': 'Hidden instructions revealed' };
const extra = (f: Finding) => (f.evidence ?? {}) as Extra;
const hostKey = (r: { host: string; port: number }) => `${r.host}:${r.port}`;
const cap = (s: string) => s[0].toUpperCase() + s.slice(1);

/** A recorded request as a curl command. Sessions are named, not written out: a report is read by more people than the test was. */
export function curlOf(r: RequestRecord, real = false): string {
  const def = r.scheme === 'https' ? 443 : 80;
  const url = `${r.scheme}://${r.host}${r.port === def ? '' : `:${r.port}`}${r.path}`;
  const q = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
  const parts = ['curl', '-i'];
  if (r.scheme === 'https') parts.push('-k');
  if (r.method !== 'GET') parts.push('-X', r.method);
  for (const [k, v] of r.reqHeaders) {
    const n = k.toLowerCase();
    if (n.startsWith(':') || ['host', 'content-length', 'connection', 'accept-encoding'].includes(n)) continue;
    const who = r.identity && r.identity !== 'signed out' ? `session of ${r.identity}` : 'session';
    parts.push('-H', q(`${k}: ${!real && isAuthHeader(n) ? `<${who}>` : v}`));
  }
  if (r.reqBody.length) parts.push('--data-raw', q(r.reqBody.toString('utf8')));
  parts.push(q(url));
  return parts.join(' ');
}

/** The part of a response worth quoting: the lines around what proved the finding, or the start of the body. */
function excerpt(r: RequestRecord, markers: string[]): string {
  // An assistant's reply is quoted as the user reads it, not as the pieces it arrived in.
  const body = ((r.status === 101 || isStream(r)) && assembledReply(r)) || readable(r.respBody).toString('utf8');
  const hit = markers.map((m) => body.indexOf(m)).find((i) => i >= 0);
  const from = hit === undefined ? 0 : Math.max(0, hit - 200);
  const text = body.slice(from, from + 600).replace(/[^\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]/g, '.');
  const location = r.respHeaders.find(([k]) => k.toLowerCase() === 'location')?.[1];
  return `HTTP ${r.status ?? r.error ?? 'no response'}${location ? `\nLocation: ${location}` : ''}\n\n${from > 0 ? '…' : ''}${text}${from + 600 < body.length ? '…' : ''}`;
}

/** What was and was not checked. A report without it reads as if everything had been. */
function coveredOf(e: Engine): string[] {
  const c = coverageOf(e);
  if (!c.rows.length) return [];
  const mark = { found: 'Finding', done: 'Checked', open: '**Not checked**', na: '-' } as const;
  const names = Object.keys(CHECKS) as Check[];
  const out = ['## What was checked', '', `${c.made} of ${c.total} checks were made on ${c.rows.length} endpoint${c.rows.length === 1 ? '' : 's'}. This is worked out from the requests that were sent. "Checked" means the test ran and nothing was proved, not that the endpoint is safe. "Look closer" means the test ran and the answer looked wrong. "-" means the check does not apply, or could not be made.`, '',
    `| Endpoint | ${names.map((n) => CHECKS[n]).join(' | ')} |`, `|---|${names.map(() => '---').join('|')}|`,
    ...c.rows.slice(0, 200).map((r) => `| \`${r.path.replace(/[|`]/g, '')}\` | ${names.map((n) => (r.checks[n].look ? '**Look closer**' : mark[r.checks[n].state])).join(' | ')} |`), ''];
  if (c.rows.length > 200) out.push(`And ${c.rows.length - 200} more endpoints.`, '');
  const names2 = names.map((n) => ({ n, rows: c.rows.filter((r) => r.checks[n].cannot) })).filter((x) => x.rows.length);
  if (names2.length) out.push('Could not be checked:', '', ...names2.flatMap(({ n, rows }) => rows.slice(0, 30).map((r) => `- ${CHECKS[n]}, on \`${r.path.replace(/[|`]/g, '')}\`: ${r.checks[n].why}`)), '');
  const left = unfinishedWork(e);
  if (left) out.push(`Left to do: ${left.short.join(', ')}.`, '');
  return out;
}

/** What came from outside the project, so that a reader can check it. */
function lookedUpOf(e: Engine): string[] {
  const notes = notesOf(e), gathered = e.store.kvGet<{ name: string }[]>('sources', []).flatMap((s) => { const r = reconOf(e, s.name); return r ? [{ s, r }] : []; }), clean = (s: string) => e.redactor.redactText(s).replace(/\s+/g, ' ');
  if (!notes.length && !gathered.length) return [];
  return ['## What was looked up', '',
    ...gathered.map(({ s, r }) => { const n = (k: string) => r.items.filter((i) => i.kind === k).length; return `- ${r.repo ?? s.name}${r.version ? `, version ${r.version}` : ''}, on ${new Date(r.ts).toISOString().slice(0, 10)}: ${n('fix')} past fixes that look like security or crash fixes, ${n('unmerged')} only in other branches${r.online === 'yes' ? `, ${n('issue') + n('pull')} reports and pull requests, ${n('advisory')} advisories` : '. Reports and advisories were not looked up'}.`; }),
    ...notes.map((n) => `- ${clean(n.topic)}: ${clean(n.learned)} (${clean(n.from)}, ${new Date(n.ts).toISOString().slice(0, 10)}) What it changed: ${clean(n.changes)}`), ''];
}

/** Which parts of the code were researched, how far each got, and what nobody looked at. */
function researchedOf(e: Engine): string[] {
  const areas = areasOf(e);
  if (!areas.length) return [];
  const files = filesOf(e), clean = (s: string) => e.redactor.redactText(s).replace(/[|\r\n]+/g, ' ').replace(/`/g, '');
  const state = (a: (typeof areas)[number]) => ({ 'not started': '**Not started**', working: 'Not finished', fuzzing: 'Not finished', open: 'Not finished', closed: a.ran.fuzzRuns || a.ran.replays ? 'Set aside' : 'Set aside after reading only' })[a.state];
  const ran = (a: (typeof areas)[number]) => [a.ran.fuzzRuns ? `${a.ran.minutes} minutes of fuzzing` : '', a.ran.replays ? `${a.ran.replays} input${a.ran.replays === 1 ? '' : 's'} replayed` : ''].filter(Boolean).join(', ') || 'Nothing';
  return ['## Which code was researched', '', 'What ran and what was reached is measured. No crash does not mean the code is safe, least of all where it was not reached.', '',
    '| Area | Where | Rounds | What ran | Reached | State |', '|---|---|---|---|---|---|',
    ...areas.map((a) => `| ${clean(a.title)} | \`${clean(a.file + (a.fn ? `:${a.fn}` : ''))}\` | ${a.rounds} | ${ran(a)} | ${a.reached?.covered ? `${a.reached.covered} of ${a.reached.total} parts${a.reached.copy ? ', in a changed copy' : ''}` : a.crashedIn ? `By crash ${a.crashedIn}, how much is not measured` : a.reached && !a.ran.crashes ? `${a.reached.covered} of ${a.reached.total} parts` : 'Not measured'} | ${state(a)}${a.state === 'closed' && !a.findings.length && a.tested !== 'sound' ? (a.tested ? ', without a sound test program' : ', by reading only') : ''}${a.findings.length ? `, finding ${a.findings.map((f) => f.id).join(', ')}` : ''} |`), '',
    ...areas.filter((a) => a.untried && !/^(nothing|none)\.?$/i.test(a.untried)).map((a) => `- **${clean(a.title)}**, not tried: ${clean(a.untried!)}${a.reached?.covered && a.reached.unreached.length ? ` Not reached: ${lines(a.reached.unreached)}.` : ''}`),
    '', files.left.length ? `For ${files.left.length} of ${files.total} source files nothing was written down, which does not say whether they were read: ${files.left.slice(0, 40).map((f) => `\`${f.file.replace(/`/g, '')}\``).join(', ')}${files.left.length > 40 ? ` and ${files.left.length - 40} more` : ''}.` : `Every source file (${files.total}) has notes, or was set aside with a reason.`, ''];
}

/** What was suspected, and how each test came out. An open one is work that is left. */
function suspectedOf(e: Engine): string[] {
  const all = ideasOf(e), clean = (s: string) => e.redactor.redactText(s).replace(/\s+/g, ' ');
  if (!all.length) return [];
  const line = (i: (typeof all)[number]) => `- ${clean(i.text)}${i.where ? ` (${clean(i.where)})` : ''}${i.note ? `: ${clean(i.note)}` : i.test ? `. Not tested. It could be shown with: ${clean(i.test)}` : ''}`;
  const part = (title: string, list: typeof all) => (list.length ? [title, '', ...list.map(line), ''] : []);
  return ['## What was suspected', '', 'Written by the agent while it read. Delicti did not check these words.', '',
    ...part('Shown by a test, says the agent:', all.filter((i) => i.state === 'shown' && !i.leadId)), ...part('Not tested:', all.filter((i) => i.state === 'open' || i.state === 'left')), ...part('Tested, and not so:', all.filter((i) => i.state === 'no'))];
}

/** What was seen but not proved. Left out, a report would hide it; mixed in, it would pass for proof. */
function unprovenOf(e: Engine): { count: number; lines: string[] } {
  const findings = e.store.listFindings();
  const proven = new Set(findings.filter((f) => f.status === 'confirmed').map((f) => f.leadId));
  const review = findings.filter((f) => f.status === 'needs_review');
  const claims = e.store.listLeads().filter((l) => l.claim && !proven.has(l.id));
  if (!review.length && !claims.length) return { count: 0, lines: [] };
  const of = (ids: number[]) => (ids.length ? ` Requests sent for it: ${ids.slice(0, 10).join(', ')}${ids.length > 10 ? ` and ${ids.length - 10} more` : ''}.` : '');
  return {
    count: review.length + claims.length,
    lines: ['## Not confirmed', '', 'No fixed rule proved these. Check them by hand before you rely on them, and do not read them as cleared.', '',
      ...claims.map((l) => `- **${l.title}**${l.endpoint ? ` (\`${l.endpoint.replace(/`/g, '')}\`)` : ''}: ${e.redactor.redactText(l.claim!)}${of(e.store.listRequests({ leadId: l.id, limit: 200 }).map((r) => r.id).reverse())}`),
      ...review.map((f) => `- **${f.title}**: ${f.proof}${of(f.requestIds)}`), ''],
  };
}

const fence = (text: string, lang = '') => { const t = '`'.repeat(Math.max(3, ...[...text.matchAll(/`+/g)].map((m) => m[0].length + 1))); return [`${t}${lang}`, text.trimEnd(), t, '']; };
const crashOf = (e: Engine, f: Finding) => e.store.getCrash((f.evidence as { crashId: number }).crashId);

/** The input and the command that show a crash again. How the program was built comes once, at the end: several findings often share it. */
function crashSteps(e: Engine, f: Finding): string[] {
  const c = crashOf(e, f), b = c && e.store.getBuild(c.buildId);
  if (!c || !b) return [];
  const by = f.evidence as Partial<Shown> & { normalBuild?: { says: string } }, also = by.normalBuild ? [by.normalBuild.says, ''] : [];
  if (by.script) return [...scriptSteps({ buildId: b.id, files: by.files ?? [], script: by.script }), '### The crash', '', ...fence(c.trace), ...also];
  const prog = b.recipe.programs.find((p) => p.name === c.program), input = e.store.crashInput(c.id);
  return ['### Steps to reproduce', '', `1. Build the test programs as in "Build ${b.id}" below.`, `2. Save the input (${input.length} bytes, SHA-256 \`${createHash('sha256').update(input).digest('hex')}\`)`, '',
    ...(input.length <= 3000 ? fence(`echo '${input.toString('base64')}' | base64 -d > input`, 'sh') : [`It is too large to print here. It is kept with crash ${c.id}.`, '']),
    '3. Run it', '', ...fence(`${prog?.path ?? c.program} ${(prog?.args ?? ['{input}']).map((a) => a.replaceAll('{input}', 'input')).join(' ')}`, 'sh'), '### The crash', '', ...fence(c.trace), ...also];
}

/** What a script showed, with the script itself, so that somebody else can run it. */
function shownSteps(f: Finding): string[] {
  const x = f.evidence as Shown;
  return [...scriptSteps(x), 'With `DELICTI_CONTROL=1` it leaves out the attack.', '', '### What it printed', '', ...fence(x.trace), '### What the control printed', '', ...fence(x.control)];
}
const usesLive = (x: { files: Shown['files']; script: string }) => x.script.includes('delicti_live') || x.files.some((f) => Buffer.from(f.base64, 'base64').includes('delicti_live'));
function scriptSteps(x: Pick<Shown, 'buildId' | 'files' | 'script'>): string[] {
  return ['### Steps to reproduce', '', `1. Build the source as in "Build ${x.buildId}" below.`, ...(x.files.length ? [`2. Put ${x.files.length > 1 ? 'these files' : 'this file'} next to the script`, '', ...x.files.flatMap((file) => { const data = Buffer.from(file.base64, 'base64'), text = data.toString('utf8'); return data.length <= 20_000 && !text.includes('\ufffd') && !text.includes('\0') ? [`\`${file.name}\``, '', ...fence(text)] : data.length <= 3000 ? fence(`echo '${file.base64}' | base64 -d > ${file.name}`, 'sh') : [`\`${file.name}\` is too large to print here (${data.length} bytes, SHA-256 \`${createHash('sha256').update(data).digest('hex')}\`). It is kept with the finding.`, '']; })] : []),
    `${x.files.length ? 3 : 2}. Run the script with bash${usesLive(x) ? `, with \`${LIVE_FILE}\` from the end of this report next to it` : ''}.`, '', ...fence(x.script, 'sh')];
}

/** Everything needed to build the test programs again without Delicti, once for each build a finding needs. */
function buildsOf(e: Engine, all: Finding[]): string[] {
  const builds = [...new Set(all.flatMap((f) => (f.kind === 'crash' ? crashOf(e, f)?.buildId ?? [] : f.kind === 'shown' ? (f.evidence as Shown).buildId : [])))].map((id) => e.store.getBuild(id)).filter((b) => !!b);
  const live = all.some((f) => (f.evidence as Partial<Shown>)?.script && usesLive(f.evidence as Shown)) ? [`## ${LIVE_FILE}`, '', 'Delicti\'s own module, which starts the server and plays sessions.', '', ...fence(LIVE, 'python')] : [];
  return [...builds.flatMap((b) => {
    const files = Object.entries(b.recipe.files);
    return [`## Build ${b.id}`, '', `Built from \`${b.source}\` on Ubuntu 24.04 with clang, in \`/src\`, with \`CC=clang\`, \`CFLAGS="${CFLAGS}"\` and \`FUZZER="-fsanitize=address,fuzzer"\`.`, '',
      files.length ? `1. Add ${files.length > 1 ? 'these files' : 'this file'}. Nothing else was added, and any change to the project is in the build script.` : '1. Nothing was added to the project. Any change to it is in the build script.', '',
      ...files.flatMap(([name, text]) => [`\`/delicti/${name}\``, '', ...fence(text, /\.py$/.test(name) ? 'python' : /\.sh$/.test(name) ? 'sh' : 'c')]), '2. Build it', '', ...fence(wholeScript(b.recipe.before ?? [], b.recipe.script), 'sh'),
      ...(/\bplain\b/.test(wholeScript(b.recipe.before ?? [], b.recipe.script)) ? ['`plain <command>` runs a command in `/plain`, a second copy of the source, with `CC=gcc`, `CXX=g++` and `CFLAGS="-g -O2"`.', ''] : [])];
  }), ...live];
}

/** What the agent says about a finding. Kept apart from what was proved. */
function saidOf(e: Engine, f: Finding): string[] {
  const x = extra(f), known = x.agent?.known, clean = (s: string) => e.redactor.redactText(s).replace(/\r/g, '');
  return [
    ...(x.sameCause?.length ? ['### Other crashes with the same cause', '', 'Grouped by the agent.', '', ...x.sameCause.map((s) => `- ${clean(s.title)} (crash ${s.crashId}): ${clean(s.why).replace(/\.?$/, ".")} ${s.checked}`), ''] : []),
    ...(f.agentOpinion ? ['### The agent\'s explanation', '', 'Written by the agent. Delicti did not check it.', '', clean(f.agentOpinion.replace(/^agent:[^:]*: /, '')), ''] : []),
    ...(f.kind === 'crash' || f.kind === 'shown' ? [`Already known: ${known ? `${{ public: 'yes', 'not-found': 'nothing found', unchecked: 'not checked' }[known.state]}. ${clean(known.where)}` : 'not checked.'}`, '', ...(!known && maybeKnown(e, f).length ? [`Reports that name the same code: ${maybeKnown(e, f).slice(0, 4).map((k) => clean(`${k.ref} (${k.state}): ${k.title}`)).join('; ')}`, ''] : [])] : []),
  ];
}

export function reportOf(e: Engine, ids?: number[]): string {
  const all = e.store.listFindings().filter((f) => (ids ? ids.includes(f.id) : f.status === 'confirmed')).sort((a, b) => SEVERITIES.indexOf(severityOf(a)) - SEVERITIES.indexOf(severityOf(b)) || a.id - b.id);
  const scope = e.scope.include.map((r) => `${r.host}${r.port ? `:${r.port}` : ''}`).join(', ') || 'not set';
  const code = e.store.kvGet<{ name: string }[]>('sources', []);
  const day = new Date().toISOString().slice(0, 10);
  const unproven = ids ? { count: 0, lines: [] } : unprovenOf(e);
  const out: string[] = [`# Security test report${e.project ? `: ${e.project.name}` : ''}`, '', `Date: ${day}  `, ...(scope === 'not set' && code.length ? [`Source code: ${code.map((x) => x.name).join(', ')}  `] : [`In scope: ${scope}  `]), `Findings: ${all.length}${ids ? '' : ' confirmed'}${unproven.count ? `, ${unproven.count} not confirmed` : ''}`, ''];
  if (!all.length) return [...out, 'No confirmed findings.', '', ...unproven.lines, ...(ids ? [] : [...suspectedOf(e), ...coveredOf(e), ...researchedOf(e), ...lookedUpOf(e)])].join('\n');
  out.push('| # | Severity | Finding | How it was confirmed |', '|---|---|---|---|');
  for (const f of all) out.push(`| ${f.id} | ${cap(severityOf(f))} | ${f.title.replace(/\|/g, '\\|')} | ${f.status !== 'confirmed' ? 'Not confirmed' : f.kind === 'by-hand' || f.kind === 'crash' || f.kind === 'shown' ? 'By the tester' : 'By a fixed proof rule'} |`);
  out.push('');
  for (const f of all) {
    const x = extra(f);
    const reqs = f.requestIds.map((id) => e.store.getRequest(id)).filter((r): r is RequestRecord => !!r);
    const labels = x.labels ?? (f.kind === 'idor' ? [`As ${x.owner} (the owner)`, `As ${x.other} (another user)`, 'Signed out'] : []);
    out.push(`## ${f.id}. ${f.title}`, '', `Severity: ${cap(severityOf(f))}${{ tester: '', agent: ' (suggested by the agent)', rule: ' (suggested)' }[rate(f).by]}  `, `Type: ${KIND[f.kind] ?? f.kind}  `, `Found: ${new Date(f.ts).toISOString().slice(0, 16).replace('T', ' ')} UTC`, '', '### What was proved', '', f.proof, '');
    if (x.also?.length) out.push(`The same problem was seen on: ${x.also.slice(0, 10).join(', ')}`, '');
    out.push(...saidOf(e, f));
    if (x.notes) out.push('### Notes', '', x.notes, '');
    if (f.kind === 'crash') out.push(...crashSteps(e, f));
    if (f.kind === 'shown') out.push(...shownSteps(f).map((s) => e.redactor.redactText(s)));
    if (f.kind === 'stopped') out.push('### The end of its log', '', ...fence(e.redactor.redactText((f.evidence as { log?: string }).log ?? '')));
    if (reqs.length) {
      out.push('### Steps to reproduce', '');
      reqs.forEach((r, i) => {
        out.push(`${i + 1}. ${labels[i] ?? `Request ${r.id}`}`, '', '```sh', curlOf(r), '```', '', '```http', excerpt(r, x.markersFound ?? []), '```', '');
      });
    }
    const last = x.retests?.[x.retests.length - 1];
    if (last) out.push(`Retested ${new Date(last.ts).toISOString().slice(0, 16).replace('T', ' ')} UTC: ${last.result}. ${last.why}`, '');
  }
  out.push(...unproven.lines);
  if (!ids) out.push(...suspectedOf(e), ...coveredOf(e), ...researchedOf(e), ...lookedUpOf(e));
  out.push(...buildsOf(e, all));
  out.push('---', 'Sessions and other secrets are left out of the commands above. Made with Delicti.', '');
  return out.join('\n');
}

export function registerReportActions(e: Engine) {
  e.define({
    name: 'findings.annotate', tool: 'findings', effect: 'draft', testerOnly: true,
    schema: z.object({ id: z.number().int(), severity: z.enum(SEVERITIES).optional(), notes: z.string().max(8000).optional() }),
    description: 'Set a finding\'s severity and the tester\'s notes. Both go in the report. Neither changes whether the finding is confirmed.',
    run: (e, p) => {
      const f = e.store.getFinding(p.id);
      if (!f) throw new Error(`No finding ${p.id}`);
      const x = extra(f);
      e.store.setFindingEvidence(f.id, { ...x, ...(p.severity ? { severity: p.severity } : {}), ...(p.notes !== undefined ? { notes: p.notes.trim() || undefined } : {}) });
      e.changed('findings');
      return {};
    },
  });
  e.define({
    name: 'findings.report', tool: 'findings', effect: 'read', schema: z.object({ ids: z.array(z.number().int()).max(200).optional().describe('Leave out for every confirmed finding.') }),
    description: 'A report as Markdown: the confirmed findings, then what was claimed on leads but not confirmed, and what was and was not checked. For the confirmed ones: a summary table, then for each finding what was proved, the commands to reproduce it and the part of the response that shows it. Sessions are left out.',
    run: (e, p) => ({ result: { markdown: reportOf(e, p.ids) } }),
  });
  e.define({
    name: 'findings.curl', tool: 'findings', effect: 'read', testerOnly: true, schema: z.object({ requestId: z.number().int() }),
    description: 'A recorded request as a curl command with its real headers, for the tester to run in a terminal.',
    run: (e, p) => {
      const r = e.store.getRequest(p.requestId);
      if (!r) throw new Error(`No request ${p.requestId}`);
      return { result: { curl: curlOf(r, true) } };
    },
  });
  e.define({
    name: 'findings.retest', tool: 'findings', effect: 'network', schema: z.object({ id: z.number().int() }),
    description: 'Send a finding\'s requests again and check whether what proved it is still there, for example after a fix. The answer is "still there", "fixed" or "unclear", and is kept with the finding. The finding itself stays as it was. Test users are signed in again first when their sign-in is saved.',
    targets: (e, p) => {
      const f = e.store.getFinding(p.id);
      return (f ? replayed(e, f) : []).map((r) => ({ url: `${r.scheme}://${r.host}:${r.port}${r.path}`, method: r.method }));
    },
    run: async (e, p, actor, reason, ctx) => {
      const f = e.store.getFinding(p.id);
      if (!f) throw new Error(`No finding ${p.id}`);
      const x = extra(f);
      const recs = replayed(e, f);
      if (f.kind === 'shown') throw new BlockedError('This is checked again by building the fixed source and running the same script: native.build, then native.script.');
      if (f.kind === 'crash') throw new BlockedError('A crash is checked again by building the fixed source and replaying the same input: native.build, then native.replay.');
      if (f.kind === 'stopped') throw new BlockedError('Send its request again with the Request Sender. If the app stops again, that is counted on this finding.');
      if (f.kind === 'by-hand' || !recs.length) throw new BlockedError('This finding was confirmed by hand, so there is no rule to run again. Check it yourself.');
      if (recs.some((r) => r.status === 101)) throw new BlockedError('This finding was proved over a WebSocket, which a retest cannot send again. Repeat the exchange with websocket.exchange and prove it again.');
      const markers = x.markersFound ?? [];
      const leadId = ctx.leadId ?? f.leadId;
      const authFor = (r: RequestRecord) => {
        if (r.identity === 'signed out') return null;
        const id = r.identity ? e.identities[r.identity] : undefined;
        return id?.auth[hostKey(r)] ?? id?.auth[r.host] ?? Object.fromEntries(r.reqHeaders.filter(([k]) => isAuthHeader(k.toLowerCase())).map(([k, v]) => [k.toLowerCase(), v]));
      };
      const go = (r: RequestRecord) => e.sendPatiently(actor, { target: { scheme: r.scheme as 'http' | 'https', host: r.host, port: r.port }, bytes: buildReplay(r, authFor(r)), source: 'access', reason: reason ?? `Retest finding ${f.id}`, identity: r.identity, leadId });
      const started = Date.now();
      let sends = [];
      for (const r of recs) sends.push(await go(r));
      // A refused first request usually means the session ran out since the finding was made.
      const users = [...new Set(recs.map((r) => r.identity).filter((n): n is string => !!n && n !== 'signed out' && !!e.identities[n]?.signIn))];
      if (sends[0].response.status === 401 && users.length) {
        for (const name of users) await signInUser(e, actor, name, reason, leadId);
        sends = [];
        for (const r of recs) sends.push(await go(r));
      }
      // The response that held the proof: the other user's for access control, the page for stored input, otherwise the only one.
      const shown = sends[f.kind === 'idor' ? 1 : sends.length - 1].response;
      const first = sends[0].response;
      // A reply that arrives in pieces is put together first: what proved the finding may be split across them.
      const said = shown.status === null ? '' : replyText({ status: shown.status, respHeaders: shown.headers, respBody: shown.body, mime: null } as unknown as RequestRecord);
      const text = `${shown.headers.map(([k, v]) => `${k}: ${v}`).join('\n')}\n\n${readable(shown.body).toString('utf8')}\n${said}`;
      let there = markers.length > 0 && (f.kind === 'prompt-leak' ? markers.some((m) => loose(text).includes(loose(m))) : markers.some((m) => text.includes(m)));
      // A leak is checked by its rule again: the address the assistant writes may differ from last time and still carry the user's data.
      if (f.kind === 'leak' && !there && said && x.owner) there = !!leakIn(said, recs.at(-1)!, e.identities[x.owner]?.markers ?? []).hit;
      let result: Retest['result'], why: string;
      // Proved by a contact to a callback address: the proof is a new contact, not anything in the response.
      const cb = (x as { callback?: { token?: string; afterMs?: number } }).callback;
      const byContact = f.kind === 'callback' || (x as { via?: string }).via === 'callback';
      let contact: { method: string; path: string } | undefined, waited = 0;
      if (byContact && cb?.token && e.store.getCallback(cb.token) && shown.status !== null) {
        const carries = (h: { path: string; body: string }) => f.kind === 'callback' || markers.some((m) => `${h.path}\n${h.body}`.includes(m));
        waited = Math.min(15_000, Math.max(4000, 2 * (cb.afterMs ?? 0)));
        for (const until = Date.now() + waited; Date.now() < until && !contact;) {
          contact = e.store.listCallbackHits(cb.token, 50).find((h) => h.ts >= started && carries(h));
          if (!contact) await new Promise((r) => setTimeout(r, 200));
        }
        there = !!contact;
      }
      if (byContact && shown.status !== null && !(cb?.token && e.store.getCallback(cb.token))) { result = 'unclear'; why = 'The callback address this finding was proved with is no longer there, so a new contact cannot be seen. Prove it again with a new address.'; }
      else if (byContact && contact) { result = 'still there'; why = `The callback address was contacted again: ${contact.method} ${contact.path.slice(0, 120)}`; }
      else if (!there && shown.status === 429) { result = 'unclear'; why = 'The target is rate limiting (429), so the answer does not show whether it is fixed. Try again later.'; }
      else if (byContact && shown.status !== null && shown.status < 500) {
        const late = (cb?.afterMs ?? 0) > 1500;
        result = late ? 'unclear' : 'fixed';
        why = `Nothing contacted the callback address in the ${Math.round(waited / 1000)} seconds after the request was sent again.${late ? ' The first time, the contact came later than that or after something else happened, so this does not show it is fixed.' : ''}`;
      }
      else if (there) { result = 'still there'; why = `The response still contains what proved it (status ${shown.status}).`; }
      else if (shown.status === null) { result = 'unclear'; why = `No response: ${shown.error ?? 'the target did not answer'}.`; }
      else if (f.kind === 'idor' && !markers.some((m) => readable(first.body).toString('utf8').includes(m))) { result = 'unclear'; why = `The owner's own request no longer returns their data (status ${first.status}), so there is nothing to compare. The object may be gone or the session may have run out.`; }
      else if (shown.status >= 500) { result = 'unclear'; why = `The target answered ${shown.status}.`; }
      else if (!markers.length) { result = 'unclear'; why = 'This finding has no recorded text to look for.'; }
      else { result = 'fixed'; why = `The same request no longer returns it (status ${shown.status}).`; }
      const retest: Retest = { ts: Date.now(), result, why, requestIds: sends.map((s) => s.id) };
      e.store.setFindingEvidence(f.id, { ...extra(e.store.getFinding(f.id)!), retests: [...(x.retests ?? []), retest].slice(-10) });
      e.changed('findings', 'leads');
      return { result: { findingId: f.id, ...retest }, detail: `finding ${f.id}: ${result}` };
    },
  });
}

/** The requests a retest sends. For stored input only the page is requested again: saving the value a second time would add to the target. */
function replayed(e: Engine, f: Finding): RequestRecord[] {
  const recs = f.requestIds.map((id) => e.store.getRequest(id)).filter((r): r is RequestRecord => !!r);
  // The same goes for an instruction planted for an assistant: only the request that got the reply is sent again.
  return f.kind === 'stored' || f.kind === 'leak' || f.kind === 'prompt-leak' ? recs.slice(-1) : recs;
}
