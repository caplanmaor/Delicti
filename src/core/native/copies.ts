import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Frame } from './crash.js';
import type { Reached } from './sandbox.js';

/** A file the build changed, or a changed copy it made of one, by its path in the container. `shifts` turns its line numbers into the original's: from this line on, add this much. */
export type Altered = Record<string, { of: string; shifts: [line: number, add: number][] }>;

const CODE = /\.(c|cc|cpp|cxx|h|hh|hpp|hxx|inc)$/i;
const text = (b: Buffer) => b.toString('utf8').replace(/\r/g, '').split('\n').map((l) => l.trimEnd());
/** Lines that say something. Braces and blank lines are in every file. */
const telling = (ls: string[]) => new Set(ls.map((l) => l.trim()).filter((l) => l.length > 5));

/** How the lines of a changed file moved. Follows both from the top, and after a difference looks for the nearest place where they agree again. */
export function shiftsOf(from: string[], to: string[]): [number, number][] {
  const out: [number, number][] = [[1, 0]];
  let i = 0, j = 0, lost = 0;
  while (i < to.length && j < from.length) {
    if (to[i] === from[j]) { i++; j++; continue; }
    let found = false;
    if (lost < 300) for (let d = 1; d <= 150 && !found; d++) for (let a = 0; a <= d && !found; a++) {
      const x = i + a, y = j + d - a;
      if (x + 1 < to.length && y + 1 < from.length && to[x] === from[y] && to[x + 1] === from[y + 1] && (to[x] + to[x + 1]).trim().length > 5) { i = x; j = y; found = true; }
    }
    if (!found) { i++; j++; lost++; continue; }
    if (j - i !== out.at(-1)![1]) out.push([i + 1, j - i]);
  }
  return out;
}

/** The files of a build that are not as they were in the source: which to fetch, and then what each one is a copy of. */
export class Copies {
  private files = new Map<string, string>();
  constructor(private root: string) {
    const go = (dir: string, rel: string) => { for (const e of fs.readdirSync(dir, { withFileTypes: true })) { const r = rel ? `${rel}/${e.name}` : e.name; if (e.isDirectory()) go(path.join(dir, e.name), r); else if (CODE.test(e.name)) this.files.set(r, path.join(dir, e.name)); } };
    go(root, '');
  }
  /** Takes what sha256sum printed for the code files of a finished build. */
  changed(sums: string): string[] {
    return sums.split('\n').map((l) => /^([0-9a-f]{64})\s+\.\/(.+)$/.exec(l)).filter((m) => !!m).filter((m) => { const at = this.files.get(m[2]); return !at || createHash('sha256').update(fs.readFileSync(at)).digest('hex') !== m[1]; }).map((m) => m[2]);
  }
  match(got: Map<string, Buffer>): Altered {
    const out: Altered = {}, has = new Map<string, string[]>(), size = new Map<string, number>();
    if ([...got.keys()].some((f) => !this.files.has(f))) for (const [f, at] of this.files) {
      if (fs.statSync(at).size > 4_000_000) continue;
      const ls = telling(text(fs.readFileSync(at)));
      size.set(f, ls.size);
      for (const l of ls) { const had = has.get(l); if (!had) has.set(l, [f]); else if (had.length < 50) had.push(f); }
    }
    for (const [f, data] of got) {
      const mine = text(data);
      let of = this.files.has(f) ? f : null;
      if (!of) {
        const ls = telling(mine), votes = new Map<string, number>();
        for (const l of ls) for (const o of has.get(l) ?? []) votes.set(o, (votes.get(o) ?? 0) + 1);
        const best = [...votes].sort((a, b) => b[1] - a[1])[0];
        // Nearly all of it has to come from one file, and most of that file has to be there. Several files joined into one are not a copy.
        if (best && best[1] >= 5 && best[1] >= ls.size * 0.7 && best[1] >= size.get(best[0])! * 0.6) of = best[0];
      }
      if (of) out[`/src/${f}`] = { of, shifts: shiftsOf(text(fs.readFileSync(this.files.get(of)!)), mine) };
    }
    return out;
  }
}

const lineIn = (shifts: [number, number][], n: number) => { let add = 0; for (const [from, by] of shifts) { if (from > n) break; add = by; } return Math.max(1, n + add); };

/** A place in a changed copy as the place in the source it came from. `copy` keeps where it really was. */
export function original<T extends Frame>(a: Altered, f: T): T & { copy?: string } {
  const c = f.file ? a[f.file] : undefined;
  return c ? { ...f, file: `/src/${c.of}`, line: f.line === null ? null : lineIn(c.shifts, f.line), copy: f.file!.slice(5) } : f;
}
export const reachedIn = (a: Altered, all: Reached[]): Reached[] => all.map((f) => { const c = a[f.file]; return c ? { ...f, file: `/src/${c.of}`, line: lineIn(c.shifts, f.line), unreached: [...new Set(f.unreached.map((n) => lineIn(c.shifts, n)))], copy: f.file.slice(5) } : f; });
