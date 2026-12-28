import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { Engine, Projects, takeLock, TESTER } from '../src/core/index.js';
import { bringOldData } from '../src/core/oldName.js';

const fresh = () => fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-proj-'));

describe('projects', () => {
  it('starts with one project and picks up the single project of earlier versions', () => {
    const a = new Projects(fresh());
    expect(a.list()).toHaveLength(1);
    expect(a.list()[0].current).toBe(true);

    const dir = fresh();
    fs.mkdirSync(path.join(dir, 'projects'));
    fs.writeFileSync(path.join(dir, 'projects', 'default.delicti'), '');
    const b = new Projects(dir);
    expect(b.list().map((p) => p.id)).toEqual(['default']);
    expect(b.current.id).toBe('default');
  });

  it('creates, opens, renames and remembers across restarts', () => {
    const dir = fresh();
    const p = new Projects(dir);
    const first = p.current.id;
    p.note('shop.test:443');
    const second = p.create('Client B');
    p.open(second.id);
    expect(p.current.id).toBe(second.id);
    p.rename(first, '  Shop  ');
    const again = new Projects(dir);
    expect(again.current.id).toBe(second.id);
    expect(again.list().find((x) => x.id === first)).toMatchObject({ name: 'Shop', target: 'shop.test:443', current: false });
  });

  it('deletes a project and its files, but never the open one', () => {
    const p = new Projects(fresh());
    const other = p.create();
    fs.mkdirSync(p.profilesOf(other.id));
    expect(() => p.remove(p.current.id)).toThrow(/open/);
    p.remove(other.id);
    expect(fs.existsSync(p.pathOf(other.id))).toBe(false);
    expect(fs.existsSync(p.profilesOf(other.id))).toBe(false);
    expect(p.list()).toHaveLength(1);
    expect(() => p.remove('../../etc')).toThrow();
  });

  it('keeps each project\'s work apart when the engine switches', async () => {
    const p = new Projects(fresh());
    const a = p.current, b = p.create();
    const engine = new Engine(p.pathOf(a.id));
    const events: string[] = [];
    engine.on('event', (e: { type: string }) => events.push(e.type));
    await engine.dispatch(TESTER, 'scope.set', { include: [{ host: 'a.test' }], exclude: [] });
    await engine.dispatch(TESTER, 'leads.add', { title: 'Lead in A' });
    await engine.dispatch(TESTER, 'project.confirmPermission');

    engine.open(p.pathOf(b.id));
    expect(events).toContain('project');
    expect(engine.scope.include).toEqual([]);
    expect(engine.store.listLeads()).toEqual([]);
    expect(engine.store.kvGet('permissionConfirmed', false)).toBe(false);
    expect(engine.task.mode).toBe('auto');
    await engine.dispatch(TESTER, 'leads.add', { title: 'Lead in B' });

    engine.open(p.pathOf(a.id));
    expect(engine.scope.include[0].host).toBe('a.test');
    expect(engine.store.listLeads().map((l) => l.title)).toEqual(['Lead in A']);
    engine.store.close();
  });
});

describe('data from before the project was renamed', () => {
  it('is copied once, opens under the new name, and the old folder stays as it was', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-old-'));
    const [was, now] = [path.join(root, 'balrog'), path.join(root, 'delicti')];
    expect(bringOldData(was, now)).toBe(false);
    fs.mkdirSync(path.join(was, 'projects'), { recursive: true });
    const e = new Engine(path.join(was, 'projects', 'abc123.balrog'));
    e.store.kvSet('scope', { include: [{ host: 'localhost', port: 1 }], exclude: [] });
    fs.writeFileSync(path.join(was, 'projects', 'projects.json'), JSON.stringify({ current: 'abc123', projects: [{ id: 'abc123', name: 'Mine', target: 'localhost:1', createdAt: 1, lastOpened: 1 }] }));
    for (const f of ['balrog-ca.key', 'balrog-ca.pem', 'anthropic.key', 'Local State']) fs.writeFileSync(path.join(was, f), f);
    // The write-ahead file is still there, as after a crash.
    expect(fs.existsSync(path.join(was, 'projects', 'abc123.balrog-wal'))).toBe(true);
    const hold = takeLock(was)!;
    expect(() => bringOldData(was, now)).toThrow(/still open/);
    hold();
    expect(bringOldData(was, now)).toBe(true);
    e.close();
    const p = new Projects(now);
    expect(p.current.name).toBe('Mine');
    const opened = new Engine(p.pathOf('abc123'));
    expect(opened.scope.include).toEqual([{ host: 'localhost', port: 1 }]);
    opened.close();
    expect(fs.readFileSync(path.join(now, 'delicti-ca.key'), 'utf8')).toBe('balrog-ca.key');
    expect(fs.existsSync(path.join(was, 'projects', 'abc123.balrog'))).toBe(true);
    expect(bringOldData(was, now)).toBe(false);
  });
});

it('the desktop app keeps its data in a folder of its own name, whatever the npm package is called', () => {
  expect(JSON.parse(fs.readFileSync('package.json', 'utf8')).productName).toBe('delicti');
});
