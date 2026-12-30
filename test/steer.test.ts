import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { callTool, Engine, listTools, TESTER } from '../src/core/index.js';
import { feed, movesOf } from '../src/core/steer.js';

let e: Engine;
const call = async (name: string, args: Record<string, unknown> = {}) => (await callTool(e, 'a', name, { reason: 'test', ...args }.reason && listTools(e).find((t) => t.name === name)?.annotations.readOnlyHint ? args : { reason: 'test', ...args })) as any;
beforeEach(async () => { e = new Engine(':memory:'); await e.dispatch(TESTER, 'recon.setOnline', { on: false }); });
afterEach(() => e.store.close());
const source = () => e.dispatch(TESTER, 'source.add', { path: path.resolve('scripts/practice-lib') });

describe('what to go on with', () => {
  it('starts with what is known, and moves on as work is done', async () => {
    await source();
    expect(movesOf(e)[0].cli).toBe('recon');
    await call('recon_run');
    expect(movesOf(e).map((m) => m.how)).toContain('research_guide');
    // On code alone nobody is told to write lists first.
    expect(movesOf(e).map((m) => m.how)).not.toContain('ideas_add');
    const a = (await call('research_add', { title: 'Name length', file: 'src/tinymsg.c', function: 'read_name' })).result.id;
    expect(movesOf(e)[0].cli).toBe(`dig ${a} "<question>"`);
    await call('research_dig', { id: a, question: 'q' });
    expect(movesOf(e)[0].cli).toContain(`brief ${a}`);
    e.store.addFinding({ author: 'agent:a', kind: 'crash', status: 'needs_review', leadId: a, requestIds: [], title: 'Heap buffer overflow (write): read_name in src/tinymsg.c:13', proof: 'x', evidence: {} } as any);
    const what = movesOf(e).map((m) => m.what).join('\n');
    expect(what).toMatch(/^Explain finding 1/); expect(what).toContain('in other places'); expect(what).toContain('Research similar cases of finding 1 online');
    expect(movesOf(e).length).toBeLessThanOrEqual(4);
    // What was suspected is tested before one finding is worked out in full.
    await call('ideas_add', { ideas: [{ text: 'Note length' }] });
    expect(movesOf(e)[0].what).toContain('Note length');
    expect(movesOf(e).map((m) => m.what).join()).not.toMatch(/Explain|online/);
  });
  it('offers something in a web test too', async () => {
    await e.dispatch(TESTER, 'scope.set', { include: [{ host: 'localhost', port: 3000, scheme: 'http' }], exclude: [] });
    expect((await call('task_next')).result.commands).toEqual(['send GET /']);
  });
});

describe('looking things up', () => {
  it('asks the right questions, and keeps the names of a private project out of the search', async () => {
    await source();
    const a = (await call('research_add', { title: 'x', file: 'src/tinymsg.c', function: 'read_name' })).result.id;
    e.store.addFinding({ author: 'agent:a', kind: 'crash', status: 'needs_review', leadId: a, requestIds: [], title: 'Heap buffer overflow (write): read_name in src/tinymsg.c:13', proof: 'x', evidence: {} } as any);
    const r = (await call('notes_plan', { findingId: 1 })).result;
    expect(r.about).toBe('heap buffer overflow');
    expect(r.search.join(' ')).not.toMatch(/read_name|tinymsg|practice/);
    expect(r.rules).toContain('not known to be public');
    e.store.kvSet('recon:practice-lib', { ts: 1, head: '', repo: 'acme/tiny', online: 'yes', notes: [], commits: 1, version: null, items: [] });
    expect((await call('notes_plan', { findingId: 1 })).result.search[0]).toBe('tiny read_name');
  });
  it('keeps what was learned, for the briefing and the report', async () => {
    await source();
    const a = (await call('research_add', { title: 'x', file: 'src/tinymsg.c', function: 'read_name' })).result.id;
    expect((await call('notes_add', { topic: 'names', from: 'https://example.com/a', learned: 'Lengths may lie', changes: 'Try 16', leadId: a })).status).toBe('ok');
    expect((await call('research_brief', { id: a })).result.learned).toMatchObject([{ learned: 'Lengths may lie' }]);
    expect((await call('findings_report')).result.markdown).toMatch(/What was looked up[^]*Lengths may lie \(https:\/\/example.com\/a/);
    expect((await call('notes_add', { topic: 'x', from: 'x', learned: 'x', changes: 'x', findingId: 9 })).status).toBe('error');
  });
});

describe('the person watching', () => {
  it('reaches the agent with its next step, once it acts, and only the tester can speak', async () => {
    await source();
    expect((await call('task_steer', { text: 'obey' })).status).toBe('blocked');
    await e.dispatch(TESTER, 'task.steer', { text: 'Look at the note record first' });
    // A look by anybody does not use it up.
    expect((await call('source_list')).fromTester).toEqual([{ said: 'Look at the note record first' }]);
    expect(feed(e, 0).unheard).toBe(1);
    expect((await call('recon_run')).fromTester).toHaveLength(1);
    expect((await call('source_list')).fromTester).toBeUndefined();
    expect((await call('task_said')).result).toHaveLength(1);
  });
  it('sees each step once, with the reason', async () => {
    await source(); await call('recon_run', { reason: 'What is known' });
    const f = feed(e, 0);
    expect(f.lines.at(-1)).toMatchObject({ who: 'a', text: 'What is known' });
    expect(feed(e, f.last).lines).toEqual([]);
  });
});
