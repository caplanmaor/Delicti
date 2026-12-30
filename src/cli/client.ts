import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import type { ActionResult } from '../core/types.js';
import { infoFile, type DaemonInfo } from './daemon.js';
import { NeedsPerson } from './targets.js';

/** Talks to the background process. It holds no rules of its own: everything is decided at the other end. */
export class Client {
  constructor(readonly dataDir: string) {}

  private read(): DaemonInfo | null { try { return JSON.parse(fs.readFileSync(infoFile(this.dataDir), 'utf8')); } catch { return null; } }
  private async post(where: string, body: unknown): Promise<any> {
    const d = this.read();
    if (!d) throw new Error('Delicti is not running. Start a test first, such as: start http://localhost:3000');
    let res: { status: number; text: string };
    try {
      // Not fetch: that gives up after five minutes without an answer, and a build or a script can wait longer than that.
      res = await new Promise((resolve, reject) => {
        const q = http.request({ host: '127.0.0.1', port: d.port, path: where, method: 'POST', headers: { authorization: `Bearer ${d.token}`, 'content-type': 'application/json' } }, (r) => { const b: Buffer[] = []; r.on('data', (x) => b.push(x)).on('end', () => resolve({ status: r.statusCode!, text: Buffer.concat(b).toString('utf8') })).on('error', reject); });
        q.on('error', reject); q.end(JSON.stringify(body));
      });
    } catch (err) {
      const code = (err as { code?: string }).code;
      if (code === 'ECONNREFUSED') throw new Error('Delicti is not running any more. Run start to go on where it stopped.');
      throw new Error(`The connection to Delicti was lost (${code ?? (err as Error).message}). The work may still be going on: check with status.`);
    }
    if (res.status === 401) throw new Error('Delicti is not running any more. Run start to go on where it stopped.');
    if (res.status < 200 || res.status > 299) throw new Error(`Delicti answered ${res.status}.`);
    return JSON.parse(res.text);
  }
  async control(op: string, params: unknown = {}): Promise<any> {
    const r = await this.post('/control', { op, params });
    if (r.error) throw r.needsPerson ? new NeedsPerson(r.error) : new Error(r.error);
    return r.result;
  }
  private async rpc(method: string, params: unknown): Promise<any> {
    const r = await this.post('/mcp', { jsonrpc: '2.0', id: 1, method, params });
    if (r.error) throw new Error(r.error.message);
    return r.result;
  }
  async tools(): Promise<{ name: string; description: string; inputSchema: any; annotations: { readOnlyHint: boolean } }[]> { return (await this.rpc('tools/list', {})).tools; }
  /** What the person watching said, for whoever runs this command. */
  readonly said = new Set<string>();
  async call(name: string, args: Record<string, unknown> = {}): Promise<ActionResult> {
    // Silence for minutes looks like a fault. Say what it waits for.
    const tell = /^native_(replay|measure|sameCause)$/.test(name) ? setTimeout(() => { void this.control('jobs').then((j: { running: string[]; waiting: string[] }) => { if (j.waiting.length) process.stderr.write(`Waiting for a free place. Running now: ${j.running.join(', ')}.\n`); }).catch(() => {}); }, 4000) : null;
    let text: string;
    try { text = (await this.rpc('tools/call', { name, arguments: args })).content[0].text; } finally { if (tell) clearTimeout(tell); }
    const r = JSON.parse(text) as ActionResult & { fromTester?: { said: string }[] };
    for (const s of r.fromTester ?? []) this.said.add(s.said);
    return r;
  }

  /** Waits for work in a container and passes on what it prints meanwhile. `shown` counts the characters that were passed on. */
  async follow<T>(what: string, work: Promise<T>, show: (text: string) => void, most = Infinity): Promise<{ result: T; shown: number }> {
    let done = false, at = 0, shown = 0, told = false;
    const end = work.then(() => { done = true; }, () => { done = true; });
    const look = async () => {
      const o = await this.control('output', { what, from: at }).catch(() => null) as { at: number; text: string; state: string } | null;
      if (!o) return;
      at = o.at;
      if (o.text && shown < most) { const t = o.text.slice(0, most - shown); shown += t.length; show(t); }
      if (o.state === 'waiting' && !told) { told = true; const j = await this.control('jobs').catch(() => null) as { running: string[] } | null; process.stderr.write(`Waiting for a free place. Running now: ${j?.running.join(', ')}.\n`); }
    };
    while (!done) { await Promise.race([end, new Promise((r) => setTimeout(r, 1000))]); await look(); }
    return { result: await work, shown };
  }

  async running(): Promise<any | null> {
    if (!this.read()) return null;
    try { return await this.control('info'); } catch { return null; }
  }
  /** Starts the background process unless it is up. It outlives this command, and stops on `stop` or after hours unused. */
  async ensure() {
    if (await this.running()) return;
    fs.mkdirSync(this.dataDir, { recursive: true });
    const logFile = path.join(this.dataDir, 'daemon.log');
    const log = fs.openSync(logFile, 'w', 0o600);
    let ended = 0;
    const child = spawn(process.execPath, [process.argv[1], '__daemon'], { detached: true, stdio: ['ignore', log, log], windowsHide: true, cwd: this.dataDir, env: { ...process.env, DELICTI_HOME: this.dataDir } });
    child.once('exit', () => { ended = Date.now(); });
    child.once('error', () => { ended = Date.now(); });
    child.unref();
    fs.closeSync(log);
    for (let i = 0; i < 150; i++) {
      await new Promise((r) => setTimeout(r, 100));
      if (await this.running()) return;
      // It gives up at once when another start command got there first. That one is then about to answer.
      if (ended && Date.now() - ended > 3000) break;
    }
    throw new Error(fs.readFileSync(logFile, 'utf8').trim().split('\n')[0] || 'Delicti did not start.');
  }
  async stop(): Promise<boolean> {
    if (!(await this.running())) return false;
    await this.control('stop');
    // Containers are ended first, which can take a while on a busy computer.
    for (let i = 0; i < 500 && fs.existsSync(infoFile(this.dataDir)); i++) await new Promise((r) => setTimeout(r, 50));
    return true;
  }
}
