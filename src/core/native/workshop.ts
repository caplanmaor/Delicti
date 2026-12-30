import fs from 'node:fs';
import path from 'node:path';
import type { Engine } from '../engine.js';
import { reconOf } from '../recon.js';
import { codeFiles, inside, type SourceRoot } from '../source.js';
import type { CodeArea, NativeBuild, NativeCrash, NativeFuzz } from '../store.js';
import type { Reached } from './sandbox.js';

/** What makes a test program worth running. Agents get this with the guide. */
export const PROGRAM_RULES = `A test program is good when a crash in it is a crash a real user of the library can have, and when no crash means something. Before you write one, call research_brief for the area: it gives the function, who calls it and how, the setup it expects, what is known about it, and files to start from. Then:
- Enter where outside input enters, or as close to it as you can. Calling an inner function directly is faster, but then you owe it everything its callers check first. Read them and do the same.
- Set up and clean up as the project's own examples do. Free everything, keep nothing between two inputs, and use no clock, no random numbers, no threads, and no network. Where the code reads the time or a socket, stand in for that and nothing else, and never for the function you test.
- Never end the process, and do not print. Catch the errors the library throws by design: they are not bugs.
- Let the input decide as much as it can: the bytes, but also the options, the order of calls and the sizes, each taken from the first bytes. Refuse only what a real caller could never pass.
- Copy what you pass on into memory of exactly that size, so that reading one byte too many is seen.
- Use what came back, as an application would: read every field and element, write it out again, call it twice.
- Skip slow work that finds nothing, such as large sizes, waiting and logging. If a checksum or a signature stops every input, make it right in the test program, or build past it and say so.
Delicti checks each run and says whether the program was sound, weak or broken, and why. Mend a broken one before you say anything about the code.`;

// ---------------------------------------------------------------- Reading C and C++ well enough to find functions

/** The same text with comments and strings blanked out, so that positions stay the same. */
export function masked(s: string): string {
  return s.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)+'/g, (m) => m.replace(/[^\n]/g, ' '));
}
const close = (s: string, at: number, a: string, b: string): number => { let d = 0; for (let i = at; i < s.length; i++) { if (s[i] === a) d++; else if (s[i] === b && --d === 0) return i; } return -1; };
export interface Fn { name: string; start: number; body: number; end: number; line: number; endLine: number; head: string; isStatic: boolean }
const NOT_A_NAME = /^(if|for|while|switch|return|catch|sizeof|defined|else|do|__attribute__|alignas|decltype|noexcept|throw)$/;
/** The functions a file defines, in order. */
export function functionsIn(text: string): Fn[] {
  const m = masked(text), out: Fn[] = [], re = /([A-Za-z_~][\w~]*(?:\s*::\s*~?[A-Za-z_]\w*)*)\s*\(/g;
  const starts = [0]; for (let i = 0; i < m.length; i++) if (m[i] === '\n') starts.push(i + 1);
  const lineAt = (i: number) => { let a = 0, b = starts.length; while (b - a > 1) { const c = (a + b) >> 1; if (starts[c] <= i) a = c; else b = c; } return a + 1; };
  for (let x; (x = re.exec(m)); ) {
    if (NOT_A_NAME.test(x[1])) continue;
    const shut = close(m, re.lastIndex - 1, '(', ')');
    if (shut < 0) break;
    const after = /^\s*(?:(?:const|noexcept|override|final|&&?)\s*(?:\([^)]*\))?\s*)*(?:->[^{;=]+)?(?::[^;{}]*(?:\{[^{};]*\}[^;{}]*)*)?\{/.exec(m.slice(shut + 1, shut + 3000));
    if (!after) continue;
    const body = shut + after[0].length, end = close(m, body, '{', '}');
    if (end < 0) continue;
    let start = x.index;
    while (start > 0 && !/[;}{]/.test(m[start - 1])) start--;
    start += /^(\s|#[^\n]*(\\\r?\n[^\n]*)*\n)*/.exec(m.slice(start, body))![0].length;
    const head = text.slice(start, shut + 1).replace(/\s+/g, ' ').trim();
    out.push({ name: x[1].replace(/\s/g, ''), start, body, end, line: lineAt(x.index), endLine: lineAt(end), head, isStatic: /^(static|inline static)\b/.test(head) });
    re.lastIndex = end;
  }
  return out;
}
const last = (n: string) => n.replace(/\(.*$/s, '').split('::').pop()!.trim();
const rows = (text: string, from: number, to: number) => text.split(/\r?\n/).slice(from - 1, to).map((l, i) => `${from + i}\t${l.slice(0, 220)}`).join('\n');
const ASIDE = /(^|\/)(tests?|testing|unit_?tests?|examples?|samples?|demos?|fuzz\w*|bench\w*)(\/|_)|(^|\/|_)(test|example|fuzz)\w*\.\w+$/i;

/** Reads the files of a source once for one question about it. */
class Code {
  private texts = new Map<string, string>(); private fns = new Map<string, Fn[]>();
  readonly files: string[]; private until = Date.now() + 12_000;
  constructor(readonly root: SourceRoot) { this.files = codeFiles(root); }
  text(f: string): string { let t = this.texts.get(f); if (t === undefined) { try { const at = inside(this.root, f); t = fs.statSync(at).size > 4_000_000 ? '' : fs.readFileSync(at, 'utf8'); } catch { t = ''; } this.texts.set(f, t); } return t; }
  functions(f: string): Fn[] { let x = this.fns.get(f); if (!x) this.fns.set(f, (x = functionsIn(this.text(f)))); return x; }
  /** Every place that calls a function, with the function the call is in. A static function is only called in its own file, `only`: others may have one of the same name. */
  callers(name: string, only?: string): { file: string; line: number; from: Fn }[] {
    const out: { file: string; line: number; from: Fn }[] = [], re = new RegExp(`\\b${name.replace(/[^\w~]/g, '')}\\s*\\(`, 'g');
    for (const f of only ? [only] : this.files) {
      const t = this.text(f);
      if (Date.now() > this.until) break;
      if (!t.includes(name)) continue;
      const m = masked(t);
      for (const from of this.functions(f)) {
        re.lastIndex = from.body;
        const hit = re.exec(m);
        if (hit && hit.index < from.end && last(from.name) !== name) out.push({ file: f, line: m.slice(0, hit.index).split('\n').length, from });
      }
    }
    return out;
  }
}

// ---------------------------------------------------------------- What a fuzzer should know about the format

/** Words and numbers the code compares with, in the form libFuzzer reads. It guesses them slowly by itself. */
export function dictionaryOf(texts: string[]): string {
  const all = new Set<string>(), add = (b: number[]) => { if (all.size < 400) all.add(b.map((x) => `\\x${(x & 255).toString(16).padStart(2, '0')}`).join('')); };
  for (const t of texts) {
    const bare = t.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*|^\s*#\s*include[^\n]*/gm, ' ');
    for (const [, s] of bare.matchAll(/"((?:[^"\\\n]|\\.){2,40})"/g)) {
      // What is written for a person to read is not part of a format.
      if (/%[-\d.]*l*[a-z]|\\|\s\S+\s/.test(s)) continue;
      add([...Buffer.from(s, 'utf8')]);
    }
    for (const [, h] of bare.matchAll(/(?:==|!=|case|#\s*define\s+\w+|=)\s*\(?\s*0x([0-9a-fA-F]{3,8})\b/g)) {
      const n = parseInt(h, 16), size = h.length > 4 ? 4 : 2, big = Array.from({ length: size }, (_, i) => Math.floor(n / 2 ** (8 * (size - 1 - i))) & 255);
      add(big); add([...big].reverse());
    }
  }
  return [...all].map((x) => `"${x}"`).join('\n');
}
export function dictionaryFor(e: Engine, source: string, areaId: number | null | undefined): string {
  const root = e.store.kvGet<SourceRoot[]>('sources', []).find((s) => s.name === source), a = areaId ? e.store.getArea(areaId) : null;
  if (!root || !a) return '';
  const read = (f: string) => { try { return fs.readFileSync(inside(root, f), 'utf8'); } catch { return ''; } };
  const stem = a.file.replace(/\.\w+$/, '');
  return dictionaryOf([a.file, ...['h', 'hpp', 'hh'].map((x) => `${stem}.${x}`)].map(read));
}

// ---------------------------------------------------------------- The briefing for one area

const SETUP = /(create|new|init|open|alloc|setup|start|destroy|delete|free|close|release|cleanup)/i;
/** Folders with files that are not code: real examples of a format, most of the time. */
function examplesIn(root: SourceRoot): { folder: string; files: number; kinds: string[] }[] {
  const out: { folder: string; files: number; kinds: string[] }[] = [], base = fs.realpathSync(root.path);
  const go = (dir: string, depth: number) => {
    let list: fs.Dirent[]; try { list = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    const rel = path.relative(base, dir).split(path.sep).join('/');
    const mine = /(^|\/)[\w-]*(test|sample|example|corpus|data|seed|fixture)[\w-]*(\/|$)/i.test(rel) ? list.filter((f) => f.isFile() && !/\.(c|cc|cpp|cxx|h|hh|hpp|py|sh|md|txt|cmake|in|am|ya?ml|json|js|lua|rst|html?|png|svg|vcxproj|sln|gitignore|pem|key|cer|crt|conf|attr|old)$|^(Makefile|CMakeLists|\.)/i.test(f.name)) : [];
    if (mine.length) out.push({ folder: rel, files: mine.length, kinds: [...new Set(mine.map((f) => path.extname(f.name) || 'no extension'))].slice(0, 6) });
    if (depth < 7) for (const d of list) if (d.isDirectory() && !/^(\.|node_modules$|build$)/.test(d.name)) go(path.join(dir, d.name), depth + 1);
  };
  go(base, 0);
  return out.sort((a, b) => b.files - a.files).slice(0, 8);
}

/** A build that works for most projects of its kind. Only a start: options and libraries differ. */
function starter(root: SourceRoot, header: string | null, cpp: boolean, note: string): { script: string; program: string; file: string } {
  const has = (f: string) => fs.existsSync(path.join(root.path, f));
  const tops = ['.', ...fs.readdirSync(root.path, { withFileTypes: true }).filter((d) => d.isDirectory() && !/^(\.|tests?$|examples?$|docs?$)/.test(d.name)).map((d) => d.name)];
  const at = tops.find((d) => has(`${d}/CMakeLists.txt`)), auto = tops.find((d) => has(`${d}/configure.ac`) || has(`${d}/configure`)), make = tops.find((d) => has(`${d}/Makefile`));
  const build = at !== undefined && !(at !== '.' && (has('Makefile') || has('configure.ac')))
    ? `cmake -S /src/${at} -B /tmp/build -G Ninja -DCMAKE_BUILD_TYPE=None -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF\n# Look in CMakeLists.txt for the name of the library, and for options that leave out examples and tests.\ncmake --build /tmp/build -j4`
    : auto !== undefined ? `cd /src/${auto}\n[ -x configure ] || autoreconf -fi\n./configure --disable-shared --enable-static\nmake -j4\nmkdir -p /tmp/build; find /src -name '*.a' -exec cp {} /tmp/build/ \\;`
      : make !== undefined ? `make -C /src/${make} -j4 CC="$CC" CXX="$CXX" CFLAGS="$CFLAGS" CXXFLAGS="$CXXFLAGS"\nmkdir -p /tmp/build; find /src -name '*.a' -exec cp {} /tmp/build/ \\;`
        : `mkdir -p /tmp/build; cd /tmp/build\n# No build system was recognised. Compile only the files this area needs.\n$CC $CFLAGS -I/src -c /src/path/to/file.c\nar rcs libproject.a *.o`;
  const file = `area_fuzzer.${cpp ? 'cc' : 'c'}`, dir = header ? path.posix.dirname(header) : '.';
  const script = `# A library it needs that is not there: apt-get update && apt-get install -y --no-install-recommends <name>-dev\n${build}\n# Without this line the project's own errors would be hidden by a missing library.\nLIBS=$(find /tmp/build -name '*.a'); echo "libraries: $LIBS"\n${cpp ? '$CXX $CXXFLAGS' : '$CC $CFLAGS'} $FUZZER -I/src/${dir}${dir.includes('/') ? ` -I/src/${path.posix.dirname(dir)}` : ''} -I/tmp/build /delicti/${file} -Wl,--start-group $LIBS -Wl,--end-group -lm -lpthread -o /delicti/area_fuzzer\n`;
  const inc = header ? `#include "${path.posix.basename(header)}"\n` : '';
  const body = `  /* Take choices such as options and sizes from the first bytes, and the message from the rest. */\n  if (size < 2 || size > 8192) return 0;\n  size_t n = size - 1;\n  uint8_t *in = (uint8_t *)malloc(n); /* exactly as large as the input, so that reading past it is seen */\n  memcpy(in, data + 1, n);\n\n  /* ${note} */\n\n  free(in);\n  return 0;\n`;
  return { script, file, program: cpp ? `#include <cstdint>\n#include <cstdlib>\n#include <cstring>\n#include <exception>\n${inc}\nextern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n${body}}\n` : `#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n${inc}\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n${body}}\n` };
}

/** All that is needed to write a test program for an area, gathered from the source so that nothing has to be guessed. */
export function briefOf(e: Engine, root: SourceRoot, a: CodeArea) {
  const code = new Code(root), text = code.text(a.file), all = code.functions(a.file), name = a.fn ? last(a.fn) : null;
  const target = name ? all.filter((f) => last(f.name) === name).sort((x, y) => Number(y.name.endsWith(a.fn!)) - Number(x.name.endsWith(a.fn!)))[0] : undefined;
  const cpp = !/\.(c|h)$/i.test(a.file) || /\b(class|namespace|template)\b/.test(masked(text));
  const headers = code.files.filter((f) => /\.(h|hh|hpp|hxx)$/i.test(f));
  // What a user of the library can include, where the project keeps that apart from its own headers.
  const open = headers.filter((h) => /(^|\/)(include|inc|api|public)\//i.test(h) && !/(^|\/)(internal|private|impl|detail)s?\//i.test(h) && !ASIDE.test(h));
  const declares = (n: string, among = open.length ? open : headers) => among.find((h) => !ASIDE.test(h) && code.text(h).includes(n) && new RegExp(`\\b${n}\\s*\\(`).test(masked(code.text(h)))) ?? null;
  const shown = (file: string, f: Fn, line: number, max: number) => { const from = f.endLine - f.line < max ? f.line : Math.max(f.line, line - Math.floor(max * 0.7)); return { function: f.name, at: `${file}:${line}`, code: rows(code.text(file), from, Math.min(f.endLine, from + max)) }; };
  // The way in: up through the callers until something a user of the library can call.
  const wayIn: string[] = [], tips: string[] = [];
  let entry = name, header = name ? declares(name) : null;
  let tops: string[] = [];
  if (name && target) {
    const seen = new Set([name]);
    let step: { way: string[]; only?: string }[] = [{ way: [name], only: target.isStatic ? a.file : undefined }];
    for (let depth = 0; depth < 5 && step.length && !wayIn.length; depth++) {
      const next: typeof step = [];
      for (const { way, only } of step) {
        if (!only && declares(way[0])) { wayIn.push(way.join(' -> ')); continue; }
        for (const c of code.callers(way[0], only).filter((x) => !ASIDE.test(x.file)).slice(0, 12)) { const n = last(c.from.name); if (!seen.has(n)) { seen.add(n); next.push({ way: [n, ...way], only: c.from.isStatic ? c.file : undefined }); } }
      }
      if (!next.length) tops = step.map((s) => s.way[0]);
      step = next.slice(0, 20);
    }
    if (!wayIn.length) header = declares(name, headers);
    if (wayIn.length) { entry = wayIn[0].split(' -> ')[0]; header = declares(entry); }
  }
  const calls = name ? code.callers(name, target?.isStatic ? a.file : undefined) : [], used = entry && entry !== name ? code.callers(entry).filter((c) => ASIDE.test(c.file)) : calls.filter((c) => ASIDE.test(c.file));
  const body = target ? masked(text).slice(target.body, target.end) : masked(text);
  if (tops.length && !wayIn.length) tips.push(`Going up through the callers ends at ${[...new Set(tops)].slice(0, 4).join(', ')}, which nothing calls by name. Look where it is put into a function pointer or a callback, or overrides a method.`);
  if (target?.isStatic) tips.push(`${name} is static, so only its own file can call it. ${wayIn.length ? `Go in through ${entry}` : 'Go in through a caller'}, or have the test program include ${a.file} itself.`);
  if (cpp && /\bthrow\b/.test(masked(text))) tips.push('This file throws. Catch what the library throws by design, and let everything else through.');
  if (/\b(fopen|open|ifstream|ofstream|fread)\b/.test(body) || /\b(FILE|filename|fileName|path)\b/.test(target?.head ?? '')) tips.push('It works on files. Look for a way to give it memory instead. If there is none, write the input to one fixed name under /tmp and delete it after each run.');
  if (/\b(time|clock|gettimeofday|rand|srand|Hal_getTimeInMs|now)\s*\(/.test(body)) tips.push('It reads the clock or random numbers. Stand in for that one function with a fixed answer, so that an input always does the same.');
  if (/\b(recv|recvfrom|accept|Socket_read)\s*\(/.test(body) || (/\bread\s*\(/.test(body) && /sys\/socket|\bsocket\b|\bconn/i.test(text))) tips.push('It reads from a connection. Stand in for the read function and hand out the input in pieces whose sizes the input decides.');
  if (/\b(pthread_|std::thread|Thread_create|Semaphore)\w*/.test(masked(text))) tips.push('This file uses threads. Look for a mode without them, or call the handler functions yourself, one after another.');
  if (/^\s*static\s+(?!const\b|inline\b)[\w\s*]+\b\w+\s*(\[[^\]]*\])?\s*(=[^=;()]*)?;/m.test(masked(text))) tips.push('It keeps state in static variables. Reset it for every input, or an input will behave differently the second time.');
  if (/\b(xercesc|XMLReader|xmlRead\w*|xmlParse\w*|XML_Parse\w*|tinyxml2?|pugi|expat)\b/i.test(text)) tips.push('It reads XML. Try by hand, and with measure: entities that name entities, parameter entities, a DTD with a content model, an outside entity, and elements nested ten thousand deep or repeated that often. A limit on one kind of entity often leaves out another.');
  if (/\b(inflate\w*|uncompress|unzip\w*|unz[A-Z]\w*|zip_\w+|LZ4_\w+|ZSTD_\w+|BZ2_\w+|gz(read|open))\s*\(/.test(text)) tips.push('It unpacks compressed data. Try a small input that unpacks to a very large one, and an archive with names such as ../x.');
  if (name && new RegExp(`\\b${name}\\s*\\(`).test(body)) tips.push('It calls itself. Try input nested so deep that the stack runs out: a million bytes on Windows and in many threads.');
  if (/\b(reserve|resize|malloc|calloc|realloc)\s*\(|\bnew\s+[\w:]+\s*\[/.test(body)) tips.push('It reserves memory. Find out whether the size comes from the input, and measure a small input that names a huge one.');
  if (/crc|checksum|md5|sha1|sha256|hmac|signature/i.test(body)) tips.push('A checksum or signature is checked here. Compute the right one in the test program, or almost no input gets further.');
  const types = [...new Set([...(target?.head ?? '').matchAll(/\b([A-Z]\w{3,}|\w+_t|struct \w+)\b/g)].map((m) => m[1].replace(/^struct /, '')))].filter((t) => !/^(u?int\d*_t|size_t|ssize_t|NULL|FILE)$/.test(t) && t !== name).slice(0, 4);
  const layouts = types.flatMap((t) => {
    for (const f of [a.file, ...headers]) { const s = code.text(f), m = new RegExp(`\\b(struct|class)\\s+s?${t}\\b[^;{()]*\\{`).exec(masked(s)); if (m) { const from = s.slice(0, m.index).split('\n').length, end = close(masked(s), m.index + m[0].length - 1, '{', '}'), to = s.slice(0, end).split('\n').length; return [{ type: t, at: `${f}:${from}`, code: rows(s, from, Math.min(to, from + 45)) }]; } }
    return [];
  });
  const setup = header ? [...masked(code.text(header)).matchAll(/([A-Za-z_]\w*)\s*\([^;{}]*\)\s*;/g)].filter((m) => SETUP.test(m[1])).map((m) => { const s = code.text(header!), from = s.lastIndexOf(';', m.index) + 1; return s.slice(from, m.index! + m[0].length).replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*|^\s*#[^\n]*/gm, ' ').replace(/\s+/g, ' ').trim().slice(-300); }).slice(0, 16) : [];
  const about = name ? (reconOf(e, root.name)?.items ?? []).filter((i) => i.places.some((p) => p.fn === name) || new RegExp(`\\b${name}\\b`).test(`${i.title}\n${i.text}`)).slice(0, 8).map((i) => `${i.ref} (${i.kind === 'fix' ? `fixed ${i.date}` : i.state}): ${i.title}`) : [];
  const words = dictionaryFor(e, root.name, a.leadId).split('\n').filter(Boolean).length;
  const example = used[0] ?? null, want = entry && entry !== name ? code.files.flatMap((f) => code.text(f).includes(entry!) ? code.functions(f).filter((x) => last(x.name) === entry) : [])[0] : target;
  const start = starter(root, header, cpp, `Call ${want?.head ?? entry ?? 'the code under test'} the way its real callers do, then use and free what it returns.`);
  return {
    area: a.leadId, target: target ? { at: `${a.file}:${target.line}`, signature: target.head, code: rows(text, target.line, Math.min(target.endLine, target.line + 180)) } : { at: a.file, defines: all.slice(0, 60).map((f) => `${f.line}: ${f.head.slice(0, 200)}`) },
    outsideInput: a.reach || null, wayIn, header, setup, types: layouts,
    callers: calls.filter((c) => !ASIDE.test(c.file)).slice(0, 5).map((c) => shown(c.file, c.from, c.line, 30)),
    usedInTestsOrExamples: (example ? used : []).slice(0, 3).map((c) => shown(c.file, c.from, c.line, 45)),
    testProgramsInTheProject: code.files.filter((f) => code.text(f).includes('LLVMFuzzerTestOneInput')).slice(0, 10), startingInputs: examplesIn(root), known: about, tips,
    words: words ? `${words} words and numbers from this code are given to the fuzzer by itself.` : null,
    recipe: { script: start.script, files: { [start.file]: start.program }, programs: [{ name: 'area', path: '/delicti/area_fuzzer' }] },
  };
}

// ---------------------------------------------------------------- Is the test program any good?

export interface Block { fn: string; file: string; line: number; code: string; why: string }
/** The checks that kept the input from going further: the condition above each part that never ran. */
export function blocksOf(root: SourceRoot, reached: Reached[], fn: string | null, file: string): Block[] {
  const texts = new Map<string, string[]>(), out: Block[] = [];
  const text = (f: string) => { let t = texts.get(f); if (!t) { try { t = fs.readFileSync(inside(root, f), 'utf8').split(/\r?\n/); } catch { t = []; } texts.set(f, t); } return t; };
  const rel = (f: Reached) => f.file.replace(/^\/src\//, '');
  const from = (f: Reached, max: number) => {
    const t = text(rel(f)), n = f.unreached, seen = new Set<number>();
    for (let i = 0; i < n.length && seen.size < max; i++) {
      if (i && n[i] - n[i - 1] <= 3) continue;
      for (let l = n[i]; l > Math.max(f.line, n[i] - 12); l--) {
        const s = t[l - 1] ?? '';
        if (!/\b(if|switch|while|for|case)\b|\?/.test(s) || (l === n[i] && /\bcase\b/.test(s) === false && !/\)\s*[^{]*;/.test(s) && !/\bif\b/.test(s))) continue;
        if (!seen.has(l)) { seen.add(l); out.push({ fn: f.fn, file: rel(f), line: l, code: s.trim().slice(0, 200), why: `line ${n[i]} after it never ran` }); }
        break;
      }
    }
  };
  const mine = reached.filter((f) => rel(f) === file && (!fn || last(f.fn) === last(fn)));
  if (mine.some((f) => f.covered)) { for (const f of mine.filter((x) => x.covered < x.total).sort((a, b) => (b.total - b.covered) - (a.total - a.covered)).slice(0, 3)) from(f, 4); return out.slice(0, 6); }
  if (!fn) return [];
  // It was never entered, so look at the functions that call it and did run, one level up at a time.
  const code = new Code(root), ran = new Map(reached.filter((f) => f.covered).map((f) => [`${rel(f)}\0${last(f.fn)}`, f]));
  let names = [last(fn)]; const seen = new Set(names);
  for (let depth = 0; depth < 4 && names.length && !out.length; depth++) {
    const next: string[] = [];
    for (const n of names) for (const c of code.callers(n)) {
      const r = ran.get(`${c.file}\0${last(c.from.name)}`);
      if (r) {
        const t = text(c.file); let l = c.line;
        while (l > c.from.line && !/\b(if|switch|case|while|for)\b/.test(t[l - 1] ?? '')) l--;
        out.push({ fn: c.from.name, file: c.file, line: l > c.from.line ? l : c.line, code: (t[(l > c.from.line ? l : c.line) - 1] ?? '').trim().slice(0, 200), why: `${c.from.name} ran, but its call to ${n} on line ${c.line} did not` });
      } else if (!seen.has(last(c.from.name))) { seen.add(last(c.from.name)); next.push(last(c.from.name)); }
    }
    names = next.slice(0, 12);
  }
  return out.slice(0, 6);
}

export interface Grade { verdict: 'sound' | 'weak' | 'broken'; /** What is wrong, worst first, with what to do. */ mend: string[]; good: string[] }
/** Functions of the area that the test program defines by itself. Then it is not the project that is tested. */
export const standsIn = (build: NativeBuild | null, fn: string | null): boolean => !!fn && !!build && Object.entries(build.recipe.files as Record<string, string>).some(([, t]) => t.includes('LLVMFuzzerTestOneInput') && functionsIn(t).some((f) => last(f.name) === last(fn)));

/** The same for a run on record. */
export function gradeRun(e: Engine, f: NativeFuzz, ran = e.store.reachedBy(f.source, f.id)[0]): Grade & { stuck: Block[] } {
  const a = f.leadId ? e.store.getArea(f.leadId) : null, mine = a && ran ? ran.filter((r) => r.file === `/src/${a.file}` && (!a.fn || last(r.fn) === last(a.fn))) : [];
  const g = gradeOf(f, { build: e.store.getBuild(f.buildId) ?? null, fn: a?.fn ?? null, measured: !!ran?.length, crashes: f.crashIds.flatMap((id) => e.store.getCrash(id) ?? []),
    reached: mine.length ? { covered: mine.reduce((s, r) => s + r.covered, 0), total: mine.reduce((s, r) => s + r.total, 0) } : null });
  const root = e.store.kvGet<SourceRoot[]>('sources', []).find((s) => s.name === f.source);
  return { ...g, get stuck() { return a && ran && root && f.status === 'done' ? blocksOf(root, ran, a.fn, a.file) : []; } };
}

/** Judges a finished run by what was measured, never by what was said about it. */
export function gradeOf(f: NativeFuzz, o: { build: NativeBuild | null; fn: string | null; reached: { covered: number; total: number } | null; measured: boolean; crashes: NativeCrash[] }): Grade {
  const bad: string[] = [], weak: string[] = [], good: string[] = [], s = f.stats, what = o.fn ? last(o.fn) : 'the file';
  if (f.status !== 'done' || !s) return { verdict: 'broken', mend: [`It never ran: ${f.why.split('\n')[0]}`], good };
  if (f.program?.startsWith('live:')) {
    const said = Object.keys(s.answers ?? {}), again = Object.entries(s.seen ?? {}).filter(([, n]) => n > 5);
    if (s.runs >= 20 && said.length <= 1) bad.push(`Every step got the same answer${said.length ? `: ${said[0]}` : ''}. The sessions most likely stop at the door, or play returns nothing about the answer.`);
    if (s.runs >= 20 && said.length > 1 && said.every((x) => /^\(/.test(x))) bad.push(`No step got a real answer: ${said.join(', ')}.`);
    // A session that is a little wrong looks like a server that says nothing, and then nothing behind that step is tested.
    const all = Object.values(s.answers ?? {}).reduce((a, n) => a + n, 0), silent = s.answers?.['(TimeoutError)'] ?? 0;
    if (s.runs >= 20 && !bad.length && silent > all / 4 && !s.seen?.hang) weak.push(`${silent} of ${all} steps got no answer. Play the good session once without changes, and check that every step of it is answered.`);
    if (again.length) weak.push(`${again.map(([k, n]) => `${k} came ${n} times`).join(', ')} and hides what lies behind it. Correct it in a copy of the source, search in that one, and name the unchanged program as real.`);
    if (s.seconds >= 30 && s.perSecond < 1) weak.push('It plays less than one session a second. Look for waiting that could be shorter.');
    if (!bad.length) good.push(`${s.runs.toLocaleString('en')} sessions, ${said.length} different answers`);
    return { verdict: bad.length ? 'broken' : weak.length ? 'weak' : 'sound', mend: [...bad, ...weak], good };
  }
  if (standsIn(o.build, o.fn)) bad.push(`It defines ${what} by itself, so the project's own ${what} was not tested. Remove that and link the real one.`);
  const own = o.crashes.filter((c) => c.verdict === 'test-program');
  if (own.length) bad.push(`It crashes in its own code (${own[0].type}). Mend that first.`);
  if (s.runs > 2000 && (s.inputs <= 2 || s.reached < 10)) bad.push('The input changes next to nothing: every input takes the same way. Pass the bytes on, and check that nothing returns early.');
  if (o.measured && o.fn) {
    if (!o.reached) bad.push(`The build has no ${what} in it. Link the file that defines it.`);
    else if (!o.reached.covered && !o.crashes.some((c) => c.trace.includes(what))) bad.push(`No input that ended normally reached ${what}.`);
    else if (o.reached.covered < o.reached.total * 0.5) weak.push(`Only ${o.reached.covered} of ${o.reached.total} parts of ${what} ran.`);
    else good.push(`${o.reached.covered} of ${o.reached.total} parts of ${what} ran`);
  }
  if (s.seconds >= 10 && s.perSecond < 100) (s.perSecond < 10 ? bad : weak).push(`It tries only ${s.perSecond} inputs a second. A good one does a thousand or more. Look for waiting, files, logging, or setup that could be done once.`);
  else if (s.seconds >= 10) good.push(`${s.perSecond.toLocaleString('en')} inputs a second`);
  if (s.steady === false) weak.push('The same inputs did not take the same way twice. Something is kept from one input to the next, or time and random numbers play a part.');
  else if (s.steady) good.push('the same input always does the same');
  const tiny = o.crashes.find((c) => c.inputLength <= 2 && c.verdict === 'reproduced');
  if (tiny) weak.push(`Crash ${tiny.id} needs only ${tiny.inputLength} bytes. That is most often a test program that breaks a rule of the library. Compare with how the real callers call it.`);
  if (s.crashes > 50 && s.crashes > s.runs / 5000) weak.push('It keeps running into the same crash, which hides what lies behind it. Build past that crash in a copy and go on with the copy.');
  return { verdict: bad.length ? 'broken' : weak.length ? 'weak' : 'sound', mend: [...bad, ...weak], good };
}
