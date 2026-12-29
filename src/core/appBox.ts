import { spawn } from 'node:child_process';
import net from 'node:net';

/** One time the tested app stopped while requests were on their way. */
export interface Stop { id: number; ts: number; exitCode: number; log: string; requestIds: number[]; back: boolean; /** It ran on, but answered nothing any more. */ hung?: boolean }
export interface AppBox { name: string; port: number }

function docker(args: string[], timeoutMs = 20_000): Promise<{ code: number; out: string }> {
  return new Promise((resolve) => {
    const child = spawn('docker', args, { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    const take = (d: Buffer) => { out = (out + d.toString('utf8')).slice(-20_000); };
    child.stdout.on('data', take); child.stderr.on('data', take);
    const timer = setTimeout(() => child.kill(), timeoutMs);
    child.on('error', () => { clearTimeout(timer); resolve({ code: -1, out: 'Docker is not installed or not running.' }); });
    child.on('close', (code) => { clearTimeout(timer); resolve({ code: code ?? -1, out }); });
  });
}
const NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;

/** The container is only accepted when it is the one that answers at the target's port, so nothing else can be restarted through this. */
export async function boxAt(name: string, port: number): Promise<AppBox> {
  if (!NAME.test(name)) throw new Error(`"${name}" is not the name of a container.`);
  const r = await docker(['inspect', '--type', 'container', '-f', '{{json .HostConfig.PortBindings}}', name]);
  if (r.code !== 0) throw new Error(`There is no container "${name}".`);
  const at = Object.values(JSON.parse(r.out.trim() || '{}') as Record<string, { HostPort: string }[] | null>).flatMap((x) => x ?? []).map((x) => Number(x.HostPort));
  if (!at.includes(port)) throw new Error(`The container "${name}" does not serve port ${port}${at.length ? `, but ${at.join(', ')}` : ''}. Name the one that runs the app under test.`);
  return { name, port };
}

const answers = (port: number) => new Promise<boolean>((resolve) => {
  const s = net.connect({ host: '127.0.0.1', port });
  const end = (ok: boolean) => { s.destroy(); resolve(ok); };
  // Docker's own forwarder takes the connection before the app does, and drops it when nobody is behind it.
  s.setTimeout(1500, () => end(true)); s.once('connect', () => s.write('GET / HTTP/1.0\r\n\r\n')); s.once('data', () => end(true)); s.once('error', () => end(false)); s.once('close', () => end(false));
});

/** True when the app says anything at all within this time. Accepting the connection is not enough: a program stuck in a loop still does that. */
const speaks = (port: number, ms: number) => new Promise<boolean>((resolve) => {
  const s = net.connect({ host: '127.0.0.1', port }), timer = setTimeout(() => end(false), ms);
  const end = (ok: boolean) => { clearTimeout(timer); s.destroy(); resolve(ok); };
  s.once('connect', () => s.write('GET / HTTP/1.0\r\n\r\n')); s.once('data', () => end(true)); s.once('error', () => end(false)); s.once('close', () => end(false));
});

/** Ways to end that mean somebody stopped it, not that it fell over. */
const ON_PURPOSE = new Set([0, 130, 143]);

/**
 * Whether the app fell over after this time, or hangs: two plain requests in a row, eight seconds each, bring nothing. If so, it is running again when this returns, or `back` is false.
 * Null when it is still running, or when somebody stopped it: then it stays stopped.
 */
export async function startAgain(box: AppBox, since: number): Promise<Omit<Stop, 'id' | 'requestIds'> | null> {
  let code = 0, itself = false, hung = false;
  for (let i = 0; ; i++) {
    const r = await docker(['inspect', '--type', 'container', '-f', '{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}} {{.State.StartedAt}} {{.RestartCount}}', box.name]);
    if (r.code !== 0) return null;
    const [state, exit, oom, started, restarts] = r.out.trim().split(' ');
    code = Number(exit);
    if (state === 'exited' || state === 'dead') { if (ON_PURPOSE.has(code) || (code === 137 && oom !== 'true')) return null; break; }
    // Docker may have started it again by itself.
    if (state === 'restarting' || (Number(restarts) > 0 && Date.parse(started) > since)) { itself = true; break; }
    if (i === 5) { if (state !== 'running' || await speaks(box.port, 8000) || await speaks(box.port, 8000)) return null; hung = true; break; }
    await new Promise((x) => setTimeout(x, 400));
  }
  const log = (await docker(['logs', '--tail', '60', box.name])).out.replace(/\x1b\[[0-9;]*m/g, '');
  if (hung) await docker(['restart', '-t', '3', box.name], 40_000);
  else if (!itself) await docker(['start', box.name], 30_000);
  let back = false;
  for (const until = Date.now() + 45_000; !back && Date.now() < until;) { await new Promise((x) => setTimeout(x, 500)); back = await answers(box.port); }
  return { ts: Date.now(), exitCode: code, log: log.slice(-6000), back, ...(hung ? { hung } : {}) };
}

const SIGNAL: Record<number, string> = { 134: 'it ended itself (abort)', 136: 'an arithmetic error', 139: 'a memory error (segmentation fault)', 135: 'a memory error (bus error)', 132: 'an illegal instruction', 137: 'it ran out of memory' };
export const exitText = (code: number) => `exit code ${code}${SIGNAL[code] ? `, ${SIGNAL[code]}` : ''}`;
/** The lines of a log that say why, else the last ones. */
export const telling = (log: string) => { const l = log.split('\n').map((x) => x.trimEnd()).filter(Boolean), t = l.filter((x) => /signal|segfault|fatal|abort|terminate|exception|panic|sanitizer|out of memory|stack|backtrace|#\d+ /i.test(x)); return (t.length ? t : l).slice(-12); };
/** Two requests that differ only in long values are the same try. */
export function tryOf(method: string, path: string): string {
  const [p, q = ''] = path.split('?');
  return `${method} ${p}${q ? `?${[...new URLSearchParams(q)].map(([k, v]) => `${k}${/^[\w.-]{1,24}$/.test(v) ? `=${v}` : ''}`).join('&')}` : ''}`;
}
