/** Reads what a sanitizer or the system says when a program crashes. Fixed rules only: nothing here asks a model. */
export interface Frame { fn: string; file: string | null; line: number | null; /** The shared library it is in, when there is no source line. */ lib?: string; /** Set when the build changed this file, or it is a changed copy. `file` and `line` are then the original's. */ copy?: string }
export interface Crash {
  /** Such as heap-buffer-overflow, or "signal SEGV" when no sanitizer spoke. */
  type: string;
  access: 'read' | 'write' | null;
  frames: Frame[];
  /** The first frame that is neither the sanitizer's nor the system's. */
  at: Frame | null;
  /** Set when nothing of the project is in the trace, but a library it uses is. */
  inLibrary?: Frame;
  /** project: in the project's own code. test-program: in the program written to drive it. unknown: cannot be told. */
  where: 'project' | 'test-program' | 'unknown';
  /** What an exception that ended the program said. */
  said?: string;
  /** Ran out of memory or time. Worth knowing, but not a memory error. */
  resource: boolean;
  /** Crashes with the same key are the same problem. */
  key: string;
  trace: string;
}

export const PROJECT_DIR = '/src/';
/** Files the agent added live here, apart from the project, so a mistake in them is never blamed on it. */
export const ADDED_DIR = '/delicti/';

const RUNTIME = /^(__asan|__sanitizer|__interceptor|__ubsan|__msan|__lsan|___?interceptor|fuzzer::|_start$|__libc_|__GI_|raise$|abort$|__assert)/;
const SIGNALS: Record<number, string> = { 132: 'ILL', 133: 'TRAP', 134: 'ABRT', 135: 'BUS', 136: 'FPE', 139: 'SEGV' };
const ourFile = (f: Frame) => !!f.file && (f.file.startsWith(PROJECT_DIR) || f.file.startsWith(ADDED_DIR));

/** `/src/a/../b.c` as `/src/b.c`, so a path cannot look like it is somewhere it is not. */
const clean = (p: string) => { const out: string[] = []; for (const s of p.split('/')) { if (s === '..') out.pop(); else if (s && s !== '.') out.push(s); } return `/${out.join('/')}`; };

/** `f (/lib/libxml2.so.2+0x1f)`: a library the project uses. The C and C++ runtime is everybody's, and says nothing. */
const lib = (text: string) => { const m = /\((\/[^()\s]*?\/)?(lib[\w.+-]*\.so[\w.]*)\+0x/.exec(text); return m && !/^lib(c|m|stdc\+\+|gcc_s|pthread|dl|rt|c\+\+(abi)?|asan|ubsan|unwind)[.-]/.test(m[2]) ? { lib: m[2] } : {}; };

/** The first stack after `from`: numbered frames up to the first line that is not one. */
function stackAfter(lines: string[], from: number): Frame[] {
  const out: Frame[] = [];
  for (let i = from; i < lines.length && out.length < 64; i++) {
    const m = /^\s*#(\d+)\s+0x[0-9a-f]+\s+(?:in\s+)?(.*)$/i.exec(lines[i]);
    if (!m) { if (out.length) break; continue; }
    if (Number(m[1]) !== out.length) break;
    // The compiler does not always know the line. The file and the function still say where it is.
    const at = /^(.*?)\s+(\/[^\s:]+):(\d+)(?::\d+)?$/.exec(m[2]) ?? /^(.*?)\s+(\/[^\s:()]+\.\w+)$/.exec(m[2]);
    out.push(at ? { fn: at[1].trim(), file: clean(at[2]), line: at[3] ? Number(at[3]) : null } : { fn: m[2].replace(/\s+\([/<].*$/, '').trim(), file: null, line: null, ...lib(m[2]) });
  }
  return out;
}

export function parseCrash(output: string, exitCode: number | null): Crash | null {
  const lines = output.replace(/\r/g, '').split('\n');
  const start = lines.findIndex((l) => /^==\d+==\s*ERROR: \w+: /.test(l));
  let type: string, access: Crash['access'] = null, frames: Frame[] = [], resource = false, trace = '';
  if (start >= 0) {
    const m = /ERROR: (\w+): ([\w-]+)(.*)$/.exec(lines[start])!;
    type = m[2] === 'deadly' ? 'deadly-signal' : m[2] === 'SEGV' ? 'SEGV' : m[2];
    resource = /^(out-of-memory|timeout|allocation-size-too-big|calloc-overflow)$/.test(type) || /^ALARM/.test(m[2]);
    const head = lines.slice(start, start + 6).join('\n');
    access = /\bWRITE\b/.test(head) ? 'write' : /\bREAD\b/.test(head) ? 'read' : null;
    frames = stackAfter(lines, start + 1);
    const end = lines.findIndex((l, i) => i > start && /^SUMMARY: /.test(l));
    trace = lines.slice(start, end < 0 ? start + 60 : Math.min(end + 1, start + 80)).join('\n');
  } else {
    const signal = exitCode === null ? undefined : SIGNALS[exitCode];
    if (!signal) return null;
    type = `signal ${signal}`;
    trace = lines.slice(-20).join('\n');
  }
  // An exception nobody caught ends in the same few functions whatever threw it. What was said just before tells them apart.
  const about = /ABRT/.test(type) ? lines.slice(Math.max(0, start < 0 ? lines.length - 60 : start - 60), start < 0 ? undefined : start).filter((l) => /\bwhat(\(\))?:|terminate called after|\bAssertion\b.*failed/.test(l)).slice(-2) : [];
  if (about.length && start >= 0) trace = `${about.join('\n')}\n${trace}`;
  const words = /\bwhat(?:\(\))?:\s*(\S.{0,80})/.exec(about.join('\n'))?.[1].trim();
  const said = about.join(' ').replace(/^.*?(?=\b(what(\(\))?:|terminate called|\S+: Assertion))/, '').replace(/0x[0-9a-f]+|\d+/gi, '').replace(/[|\s]+/g, ' ').trim().slice(0, 160);
  const at = frames.find((f) => !RUNTIME.test(f.fn) && ourFile(f)) ?? null;
  const where = !at ? 'unknown' : at.file!.startsWith(PROJECT_DIR) ? 'project' : 'test-program';
  const inLibrary = at ? undefined : frames.find((f) => f.lib && !RUNTIME.test(f.fn) && !/operator (new|delete)/.test(f.fn));
  const mine = frames.filter((f) => !RUNTIME.test(f.fn) && (ourFile(f) || (inLibrary && f.lib && !/operator (new|delete)/.test(f.fn)))).map((f) => f.fn.replace(/\(.*$/, ''));
  // Where endless recursion runs out of stack is chance. What repeats is the cause.
  const often = type === 'stack-overflow' ? [...new Set(mine)].map((fn) => [fn, mine.filter((x) => x === fn).length] as const).filter(([, n]) => n > 3).map(([fn]) => fn).sort() : [];
  const own = often.length ? often.slice(0, 3) : mine.slice(0, 3);
  return { type, access, frames, at, ...(inLibrary ? { inLibrary } : {}), ...(words ? { said: words } : {}), where, resource, key: [type, access ?? '-', ...own, ...(said ? [said] : [])].join('|'), trace: trace.slice(0, 12_000) };
}

/** The changed file a crash went through, if any. Such a crash may come from the change. */
export const changedIn = (c: Crash) => c.frames.find((f) => f.copy)?.copy ?? null;

export interface Verdict { verdict: 'reproduced' | 'test-program' | 'unplaced' | 'resource' | 'unstable' | 'no-crash'; why: string; crash: Crash | null }

/** What several runs of the same input together show. Only the same crash every time, inside the project, counts as reproduced. */
export function judgeRuns(runs: (Crash | null)[]): Verdict {
  const place = (at: Frame) => `${at.fn} (${at.file!.slice(PROJECT_DIR.length)}${at.line ? `:${at.line}` : ''})`;
  const hits = runs.filter((r): r is Crash => !!r), crash = hits[0] ?? null;
  if (!crash) return { verdict: 'no-crash', why: `It did not crash in ${runs.length} runs.`, crash: null };
  if (hits.length < runs.length || new Set(hits.map((h) => h.key)).size > 1) return { verdict: 'unstable', why: hits.length < runs.length ? `It crashed in ${hits.length} of ${runs.length} runs and ended normally in the others.` : 'It crashed every time, but not in the same place.', crash };
  if (crash.resource) return { verdict: 'resource', why: `${crash.type === 'timeout' ? 'It ran out of time' : 'It used more memory than it may have'}. That is not a memory error, but a small input that does this can still stop a service. Measure it next to an ordinary input with native.measure (in the terminal: measure).`, crash };
  if (crash.where === 'test-program') return { verdict: 'test-program', why: `The crash is in the test program itself (${crash.at!.file}${crash.at!.line ? `:${crash.at!.line}` : ''}), so it says nothing about the project.`, crash };
  if (crash.where === 'unknown' && crash.inLibrary) return { verdict: 'reproduced', why: `The same crash in ${runs.length} of ${runs.length} clean runs, inside the library ${crash.inLibrary.lib}, in ${crash.inLibrary.fn.replace(/\(.*$/, '')}. The trace does not show how the project got there. If the test program only uses the project, the project passed this input on.`, crash };
  if (crash.where === 'unknown') return { verdict: 'unplaced', why: 'It crashes every time, but the trace does not show where. If this program was built without $CFLAGS on purpose, replay the same input on the one built with them: that is the one that counts, and this run shows that a normal build crashes too.', crash };
  return { verdict: 'reproduced', why: `The same crash in ${runs.length} of ${runs.length} clean runs, in ${place(crash.at!)}.`, crash };
}
