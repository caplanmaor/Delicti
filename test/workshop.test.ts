import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Engine, TESTER } from '../src/core/index.js';
import { blocksOf, briefOf, dictionaryOf, functionsIn, gradeOf, standsIn } from '../src/core/native/workshop.js';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-shop-'));
const put = (f: string, s: string) => { fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true }); fs.writeFileSync(path.join(dir, f), s); };
const PARSER = `#include "msg.h"
/* read_len( is not a call { */
static int count = 0;
static int
read_len(const uint8_t *p, size_t n)
{
  if (n < 4)
    return -1;
  if (crc16(p, n) != 0)
    return -1;
  return p[1];
}

int
msg_parse(struct sMsg *self, const uint8_t *p, size_t n)
{
  if (p[0] != 0x6815) {
    return 0;
  }
  if (strcmp(self->tag, "E57-DATA") == 0)
    return read_len(p, n);
  return 0;
}
`;
beforeAll(() => {
  put('CMakeLists.txt', 'project(x)');
  put('src/msg.c', PARSER);
  put('inc/msg.h', 'struct sMsg {\n  char tag[9];\n};\nstruct sMsg *Msg_create(void);\nvoid Msg_destroy(struct sMsg *self);\nint msg_parse(struct sMsg *self, const uint8_t *p, size_t n);\n');
  put('examples/show.c', '#include "msg.h"\nint main(void) {\n  struct sMsg *m = Msg_create();\n  msg_parse(m, buf, 4);\n  Msg_destroy(m);\n}\n');
  put('test/data/a.bin', 'x');
});
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));
const root = () => ({ name: 'lib', path: dir, origin: null });

describe('helping to write a test program', () => {
  it('finds functions in C and C++', () => {
    expect(functionsIn(PARSER).map((f) => [f.name, f.line, f.endLine, f.isStatic])).toEqual([['read_len', 5, 12, true], ['msg_parse', 15, 23, false]]);
    const cpp = 'namespace a {\n  Foo::Foo( int x ) : Base( x ), y_{ 1 }\n  {\n    if (x) { go(); }\n  }\n  bool Foo::read(char *b) const\n  {\n    return true;\n  }\n  void declared(int);\n  class Q { int size() const noexcept { return 1; } };\n}\n';
    expect(functionsIn(cpp).map((f) => f.name)).toEqual(['Foo::Foo', 'Foo::read', 'size']);
  });
  it('says how input gets to a function nobody outside can call, and what to watch out for', async () => {
    const e = new Engine(':memory:');
    const b = briefOf(e, root(), { leadId: 1, source: 'lib', file: 'src/msg.c', fn: 'read_len', reach: 'recv', priority: 'high' });
    e.store.close();
    expect(b.wayIn).toEqual(['msg_parse -> read_len']);
    expect(b).toMatchObject({ header: 'inc/msg.h', target: { at: 'src/msg.c:5' }, callers: [{ function: 'msg_parse', at: 'src/msg.c:21' }], usedInTestsOrExamples: [{ function: 'main' }], startingInputs: [{ folder: 'test/data', files: 1 }] });
    expect(b.setup).toEqual(['struct sMsg *Msg_create(void);', 'void Msg_destroy(struct sMsg *self);']);
    expect(b.tips.join(' ')).toMatch(/is static, so only its own file.*static variables.*checksum/);
    expect(b.recipe.script).toContain('cmake -S /src/.');
    expect(Object.values(b.recipe.files)[0]).toMatch(/#include "msg.h"[^]*Call int msg_parse\(struct sMsg \*self/);
  });
  it('takes the words of a format from the code, and none that are for people', () => {
    const d = dictionaryOf([PARSER, 'printf("could not read it"); x("%d\\n"); if (m == 0x57415645) {}']);
    expect(d).toContain('"\\x45\\x35\\x37\\x2d\\x44');
    expect(d).toContain('"\\x68\\x15"'); expect(d).toContain('"\\x15\\x68"'); expect(d).toContain('"\\x57\\x41\\x56\\x45"');
    expect(d.split('\n')).toHaveLength(5);
  });
  it('shows the check that stopped the inputs, in the function or in the one that calls it', () => {
    const at = (fn: string, line: number, covered: number, unreached: number[]) => ({ fn, file: '/src/src/msg.c', line, covered, total: 6, unreached });
    expect(blocksOf(root(), [at('read_len', 5, 3, [11])], 'read_len', 'src/msg.c')).toMatchObject([{ line: 9, code: 'if (crc16(p, n) != 0)' }]);
    expect(blocksOf(root(), [at('read_len', 5, 0, []), at('msg_parse', 15, 2, [20, 21])], 'read_len', 'src/msg.c')).toMatchObject([{ fn: 'msg_parse', line: 20, why: 'msg_parse ran, but its call to read_len on line 21 did not' }]);
  });
  it('judges a test program by what was measured', () => {
    const stats = { runs: 500_000, perSecond: 9000, reached: 200, inputs: 60, crashes: 0, seconds: 60, steady: true };
    const f = (s: object = {}) => ({ status: 'done', why: '', stats: { ...stats, ...s } }) as any;
    const build = (t: string) => ({ recipe: { files: { 'f.c': t } } }) as any;
    const o = { build: build('int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { read_len(d, n); return 0; }'), fn: 'read_len', reached: { covered: 9, total: 10 }, measured: true, crashes: [] };
    expect(gradeOf(f(), o)).toMatchObject({ verdict: 'sound', mend: [] });
    expect(gradeOf(f(), { ...o, build: build('int read_len(const uint8_t *p, size_t n) { return 0; }\nint LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { return read_len(d, n); }') }).mend[0]).toMatch(/defines read_len by itself/);
    // A corrected copy of a whole file is not a test program that fakes something.
    expect(standsIn(build('int read_len(int a) { return a; }'), 'read_len')).toBe(false);
    expect(gradeOf(f(), { ...o, reached: { covered: 0, total: 10 } }).verdict).toBe('broken');
    expect(gradeOf(f(), { ...o, reached: null }).mend[0]).toMatch(/no read_len in it/);
    expect(gradeOf(f({ inputs: 1 }), o).verdict).toBe('broken');
    expect(gradeOf(f({ perSecond: 40 }), o).verdict).toBe('weak');
    expect(gradeOf(f({ steady: false }), o).mend[0]).toMatch(/did not take the same way twice/);
    expect(gradeOf({ status: 'failed', why: 'x', stats: null } as any, o).verdict).toBe('broken');
    const live = (answers: Record<string, number>, seen = {}) => gradeOf({ ...f({ runs: 90, answers, seen } as any), program: 'live:x' } as any, o);
    expect(live({ OK: 60, NO: 9, '(TimeoutError)': 5 })).toMatchObject({ verdict: 'sound' });
    expect(live({ OK: 60, '(TimeoutError)': 40 }).mend).toEqual([expect.stringContaining('40 of 100 steps got no answer')]);
    expect(live({ OK: 60, '(TimeoutError)': 40 }, { hang: 2 }).mend).toEqual([]);
    expect(live({ OK: 90 }).verdict).toBe('broken');
  });
  it('gives the briefing to agents once there is source code', async () => {
    const e = new Engine(':memory:');
    await e.dispatch(TESTER, 'source.add', { path: dir });
    const a = (await e.dispatch(TESTER, 'research.add', { title: 'Length', file: 'src/msg.c', function: 'read_len' })).result as { id: number };
    expect((await e.dispatch(TESTER, 'research.brief', { id: a.id })).result).toMatchObject({ area: a.id, words: expect.stringMatching(/^\d+ words/) });
    e.store.close();
  });
});
