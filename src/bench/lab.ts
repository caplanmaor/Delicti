import { spawn } from 'node:child_process';
import net from 'node:net';
import path from 'node:path';

export interface Lab { ports: Record<'notes' | 'desk', number>; stop(): void }

const freePort = () => new Promise<number>((resolve, reject) => {
  const s = net.createServer().once('error', reject).listen(0, '127.0.0.1', () => { const { port } = s.address() as net.AddressInfo; s.close(() => resolve(port)); });
});

/** Starts a private copy of the practice apps. Agents change their data, so every run needs a fresh one. */
export async function startLab(root: string): Promise<Lab> {
  // A port that was free can be taken by another program before the app has it.
  for (let i = 1; ; i++) {
    try { return await start(root); } catch (err) { if (i === 3) throw err; }
  }
}

async function start(root: string): Promise<Lab> {
  const ports = { notes: await freePort(), desk: await freePort() };
  const child = spawn(process.execPath, [path.join(root, 'scripts', 'vuln-lab.mjs')], {
    env: { ...process.env, ELECTRON_RUN_AS_NODE: '1', LAB_NOTES_PORT: String(ports.notes), LAB_DESK_PORT: String(ports.desk) },
    stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
  });
  await new Promise<void>((resolve, reject) => {
    let out = '', err = '';
    const timer = setTimeout(() => { child.kill(); reject(new Error('The practice apps did not start in 15 seconds.')); }, 15_000);
    child.stdout.on('data', (d) => { out += d; if (/Notes on/.test(out) && /Desk\s+on/.test(out)) { clearTimeout(timer); resolve(); } });
    child.stderr.on('data', (d) => { err += d; });
    child.once('error', (e) => { clearTimeout(timer); reject(e); });
    child.once('exit', () => { clearTimeout(timer); reject(new Error(`The practice apps stopped: ${err.trim().slice(0, 300)}`)); });
  });
  return { ports, stop: () => { child.kill(); } };
}
