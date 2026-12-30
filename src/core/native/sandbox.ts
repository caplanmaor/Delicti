import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { SourceRoot } from '../source.js';
import { SECRET_FILE } from '../source.js';
import { Copies, type Altered } from './copies.js';
import type { Program } from './recipe.js';

export interface NativeLimits { memoryMb: number; cpus: number; diskMb: number; buildMinutes: number; replaySeconds: number; totalMinutes: number; /** How many builds and runs may go on at the same time. */ parallel: number }
export const DEFAULT_NATIVE_LIMITS: NativeLimits = { memoryMb: 2048, cpus: 2, diskMb: 4000, buildMinutes: 15, replaySeconds: 20, totalMinutes: 120, parallel: Math.max(1, Math.min(3, Math.floor(os.cpus().length / 4), Math.floor(os.totalmem() / 4e9))) };

export interface BuildJob { /** The image of an earlier build to go on from, instead of a fresh copy of the source. */ base?: string; /** What the build prints, as it comes. */ onText?: (t: string) => void; source: SourceRoot; script: string; files: Record<string, string>; programs: Program[]; hosts: string[]; limits: NativeLimits; signal: AbortSignal }
export interface BuildResult { ok: boolean; why: string; log: string; image: string | null; skipped: string[]; refused: string[]; altered?: Altered; /** Programs that are not there although the script went through. */ missing?: string[] }
export interface FuzzStats { runs: number; perSecond: number; reached: number; inputs: number; crashes: number; seconds: number; /** The second at which it last reached new code. */ lastGain?: number; /** Whether the same inputs took the same way twice. Not there when there was no time to see. */ steady?: boolean; /** For a running server: what it answered and what went wrong, with how often, and how often it was started. */ answers?: Record<string, number>; seen?: Record<string, number>; starts?: number }
/** How much of one function of the project ran, and the lines in it that did not. */
export interface Reached { fn: string; file: string; line: number; covered: number; total: number; unreached: number[]; /** Set when it was measured in a file the build changed. */ copy?: string }
export interface FuzzResult { started: boolean; stats: FuzzStats; log: string; /** Smallest first, with what the program printed for each, or null if there was no time to see. */ crashes: { input: Buffer; output: string | null }[]; corpus: Buffer[]; /** Null when it could not be measured. */ reached: Reached[] | null }
export interface RunResult { exitCode: number | null; output: string; ms: number; timedOut: boolean }

/** Where C and C++ projects get their packages. Everything else is refused while building, and nothing is reachable afterwards. */
export const PACKAGE_HOSTS = ['archive.ubuntu.com', 'security.ubuntu.com', 'ports.ubuntu.com', 'github.com', 'codeload.github.com', 'githubusercontent.com', 'pypi.org', 'files.pythonhosted.org', 'center2.conan.io'];

const TOOLS_IMAGE = 'delicti-native:3';
const TOOLS = `FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends clang llvm lld libclang-rt-18-dev gcc g++ gdb make cmake ninja-build autoconf automake libtool pkg-config bison flex git python3 ca-certificates curl patch xz-utils iproute2 && rm -rf /var/lib/apt/lists/* && printf '%s\\n' '#!/bin/bash' 'cd /plain && unset FUZZER ASAN_OPTIONS && CC=gcc CXX=g++ CFLAGS="-g -O2" CXXFLAGS="-g -O2" LDFLAGS= exec bash -euo pipefail -c "$*"' > /usr/local/bin/plain && chmod +x /usr/local/bin/plain
`;
const LABEL = ['--label', 'dev.delicti=1'];
/** The last one lets the fuzzer see which code an input reaches, and does nothing in other programs. Without -fno-inline, small functions vanish into their callers and nobody can see whether they ran. */
export const CFLAGS = '-g -O1 -fno-inline -fno-omit-frame-pointer -fsanitize=address,fuzzer-no-link';
const ASAN = 'abort_on_error=0:exitcode=77:detect_leaks=0:symbolize=1:allocator_may_return_null=1:handle_abort=1';

/** The only way out of a build container. It passes on requests to the listed hosts, and never to a private address. */
const PROXY = `
import asyncio, ipaddress, sys
from urllib.parse import urlsplit
ALLOW = sys.argv[1:]
async def pipe(r, w):
    try:
        while True:
            d = await r.read(65536)
            if not d: break
            w.write(d); await w.drain()
    except Exception: pass
    finally:
        try: w.close()
        except Exception: pass
async def serve(r, w):
    try:
        head = await asyncio.wait_for(r.readuntil(b"\\r\\n\\r\\n"), 30)
        first, *rest = head.decode("latin1").split("\\r\\n")
        method, target, _ = first.split(" ", 2)
        if method == "CONNECT":
            host, port = target.rsplit(":", 1); port = int(port); want = 443
        else:
            u = urlsplit(target); host, port = u.hostname or "", u.port or 80; want = 80
            if u.scheme != "http" or method not in ("GET", "HEAD"): port = 0
        host = host.lower().rstrip(".")
        if port != want or not any(host == a or host.endswith("." + a) for a in ALLOW):
            print("REFUSED", host[:200], flush=True)
            w.write(b"HTTP/1.1 403 Forbidden\\r\\nConnection: close\\r\\n\\r\\nNot a package site.\\n"); await w.drain(); w.close(); return
        found = [i[4][0] for i in await asyncio.get_running_loop().getaddrinfo(host, port, type=1)]
        ip = next((i for i in found if ipaddress.ip_address(i).is_global), None)
        if not ip: raise OSError("no public address")
        R, W = await asyncio.wait_for(asyncio.open_connection(ip, port), 20)
        if method == "CONNECT":
            w.write(b"HTTP/1.1 200 OK\\r\\n\\r\\n")
        else:
            path = (u.path or "/") + ("?" + u.query if u.query else "")
            keep = [h for h in rest if h and not h.lower().startswith(("proxy-", "connection:", "host:"))]
            W.write("\\r\\n".join([f"{method} {path} HTTP/1.1", f"Host: {host}", *keep, "Connection: close", "", ""]).encode("latin1"))
        await asyncio.gather(pipe(r, W), pipe(R, w))
    except Exception:
        try: w.close()
        except Exception: pass
async def main():
    s = await asyncio.start_server(serve, "0.0.0.0", 8899, limit=65536)
    async with s: await s.serve_forever()
asyncio.run(main())
`;

const MAX_LOG = 256 * 1024;
interface Out { code: number | null; output: string; timedOut: boolean; ms: number }

/** Runs docker itself. Arguments go as a list, never through a shell. */
function docker(args: string[], o: { input?: Buffer | string; /** Both outputs as they come, next to whatever else is done with them. */ onText?: (t: string) => void; onOut?: (d: Buffer) => void; onErr?: (d: Buffer) => void; timeoutMs?: number; signal?: AbortSignal; onTimeout?: () => void } = {}): Promise<Out> {
  return new Promise((resolve, reject) => {
    // A stop that came between two steps counts for the next one too. Otherwise it would run on with nobody listening.
    if (o.signal?.aborted) { reject(new Error('It was stopped.')); return; }
    const t0 = Date.now();
    const child = spawn('docker', args, { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    // The start says what was run and the end says what went wrong, so both are kept.
    let head = '', tail = '', timedOut = false;
    const take = (d: Buffer) => { const s = d.toString('utf8'); if (head.length < MAX_LOG / 4) head += s; else { tail += s; if (tail.length > MAX_LOG) tail = tail.slice(-MAX_LOG * 0.75); } };
    child.stdout.on('data', o.onOut ?? take); child.stderr.on('data', (d: Buffer) => { take(d); o.onErr?.(d); });
    if (o.onText) for (const s of [child.stdout, child.stderr]) { const t = new StringDecoder('utf8'); s.on('data', (d: Buffer) => o.onText!(t.write(d))); }
    const end = () => { o.onTimeout?.(); child.kill(); };
    const timer = o.timeoutMs ? setTimeout(() => { timedOut = true; end(); }, o.timeoutMs) : null;
    o.signal?.addEventListener('abort', end, { once: true });
    child.on('error', (err: NodeJS.ErrnoException) => reject(new Error(err.code === 'ENOENT' ? 'Docker is not installed, and this needs it. Install Docker, then try again.' : err.message)));
    child.on('close', (code) => { if (timer) clearTimeout(timer); o.signal?.removeEventListener('abort', end); resolve({ code, output: head + tail, timedOut, ms: Date.now() - t0 }); });
    child.stdin.on('error', () => {});
    child.stdin.end(o.input ?? '');
  });
}
async function must(args: string[], o: Parameters<typeof docker>[1] = {}): Promise<string> {
  const r = await docker(args, { timeoutMs: 120_000, ...o });
  if (r.code !== 0) throw new Error(`docker ${args[0]} failed: ${r.output.trim().slice(-600) || `exit code ${r.code}`}`);
  return r.output.trim();
}

/** What every container that runs somebody else's code gets, whatever it is for. */
export function lockedDown(l: NativeLimits, pids: number): string[] {
  return ['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--memory', `${l.memoryMb}m`, '--memory-swap', `${l.memoryMb}m`, '--cpus', String(l.cpus), '--pids-limit', String(pids), '--ulimit', 'core=0', ...LABEL];
}

/** The arguments for one clean run: no network, nothing writable but a small /tmp, no privileges, no other user's files. */
export function replayArgs(image: string, name: string, p: Program, l: NativeLimits): string[] {
  return ['run', '--rm', '-i', '--init', '--name', name, '--network', 'none', '--read-only', '--tmpfs', '/tmp:rw,size=256m', '--user', '65534:65534', '--workdir', '/tmp', '--log-driver', 'none',
    '-e', `ASAN_OPTIONS=${ASAN}`, '-e', 'HOME=/tmp', ...lockedDown(l, 64), image, 'bash', '-c', 'cat > /tmp/input && exec "$@"', 'replay', p.path, ...p.args.map((a) => a.replaceAll('{input}', '/tmp/input'))];
}

/** Runs the program under a small watcher that says how long it took and how much memory it had at most. The mark is random, so the program cannot pass off a line of its own. */
const WATCH = `import resource,signal,subprocess,sys,time
mark,limit=sys.argv[1],float(sys.argv[2])
t=time.monotonic(); p=subprocess.Popen(sys.argv[3:],stdin=subprocess.DEVNULL); late=0
try: p.wait(limit)
except subprocess.TimeoutExpired: late=1; p.kill(); p.wait()
s=time.monotonic()-t
sys.stderr.write("\\n%s %.3f %d %d %d\\n"%(mark,s,resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,p.returncode,late))`;
export function measureArgs(image: string, name: string, mark: string, p: Program, l: NativeLimits): string[] {
  const args = replayArgs(image, name, p, l), at = args.indexOf('bash');
  return [...args.slice(0, at), 'bash', '-c', 'cat > /tmp/input && exec python3 -c "$@"', 'measure', WATCH, mark, String(l.replaySeconds), ...args.slice(at + 4)];
}
export function parseMeasure(output: string, mark: string): Omit<Measured, 'output'> | null {
  const m = [...output.matchAll(new RegExp(`^${mark} ([\\d.]+) (\\d+) (-?\\d+) ([01])\\s*$`, 'gm'))].pop();
  return m ? { seconds: Number(m[1]), peakMb: Math.round(Number(m[2]) / 1024), exitCode: Number(m[3]), timedOut: m[4] === '1' } : null;
}

const MAX_BACK = 20;
/** Files come in as one line each, up to an empty line. What the script leaves in /tmp/out goes out the same way, marked with a word it is never told. */
const SCRIPT = `mark=$1; mkdir /tmp/work /tmp/out; while read -r n d && [ -n "$n" ]; do printf %s "$d" | base64 -d > "/tmp/work/$n"; done
cd /tmp/work; timeout -k 2 "$2" bash ./.script < /dev/null; code=$?
find /tmp/out -maxdepth 1 -type f -size -1000k | sort | head -${MAX_BACK} | while read -r f; do printf '\\n%s %s ' "$mark" "$(basename "$f" | tr -c 'A-Za-z0-9._\\n-' _)"; base64 -w0 "$f"; done; echo; exit $code`;
/** Four hosts to play with, on a card that leads nowhere: an attacker and a server need addresses of their own to show who is trusted. */
const NET = `ip link add v0 type dummy && ip link set v0 up multicast on || exit 1
for i in 1 2 3 4; do ip addr add 10.9.0.$i/24 dev v0; ip addr add fd00::$i/64 dev v0 nodad; done; ip route add 224.0.0.0/4 dev v0; ip -6 route add ff00::/8 dev v0 table local; echo ready; exec sleep "$1"`;
/** Sets that up. Only Delicti's own image and text run here, since it may change the network. The script then joins it without that right. */
export function netArgs(name: string, seconds: number): string[] {
  return ['run', '-d', '--rm', '--pull', 'never', '--name', name, '--network', 'none', '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN', '--security-opt', 'no-new-privileges', '--read-only', '--memory', '64m', '--pids-limit', '32',
    '--sysctl', 'net.ipv6.conf.all.disable_ipv6=0', '--sysctl', 'net.ipv6.conf.default.disable_ipv6=0', ...LABEL, TOOLS_IMAGE, 'bash', '-c', NET, 'net', String(seconds)];
}
/** A script of the agent's own in a copy of what was built: as locked down as a replay, with a little more room. */
export function scriptArgs(image: string, name: string, mark: string, seconds: number, l: NativeLimits, /** The container whose closed network it joins. */ net?: string): string[] {
  return ['run', '--rm', '-i', '--init', '--name', name, '--network', net ? `container:${net}` : 'none', '--read-only', '--tmpfs', '/tmp:rw,exec,size=512m', '--user', '65534:65534', '--workdir', '/tmp', '--log-driver', 'none',
    '-e', `ASAN_OPTIONS=${ASAN}`, '-e', 'HOME=/tmp', ...lockedDown(l, 256), image, 'bash', '-c', SCRIPT, 'script', mark, String(seconds)];
}

/** The same clean run, but to see which lines of the project one input reaches. Only for libFuzzer programs. */
export function reachArgs(image: string, name: string, p: Program, l: NativeLimits): string[] {
  const args = replayArgs(image, name, p, l), at = args.indexOf('bash');
  return [...args.slice(0, at), 'bash', '-c', `mkdir /tmp/one; cat > /tmp/one/input; "$1" -runs=0 -print_coverage=1 /tmp/one 2>&1 < /dev/null | grep -aE '^(UN)?COVERED_FUNC|^ +UNCOVERED_PC' | head -c 20000000`, 'reach', p.path];
}

/** What libFuzzer prints while it runs, such as "#765646: cov: 4 ft: 4 corp: 3 exec/s: 0 oom/timeout/crash: 0/0/37 time: 8s job: 38". */
export function parseStats(text: string): FuzzStats | null {
  const m = [...text.matchAll(/^#(\d+): cov: (\d+) ft: \d+ corp: (\d+) .*?oom\/timeout\/crash: \d+\/\d+\/(\d+) time: (\d+)s/gm)].pop();
  if (!m) return null;
  const [runs, reached, inputs, crashes, seconds] = m.slice(1).map(Number);
  return { runs, reached, inputs, crashes, seconds, perSecond: Math.round(runs / Math.max(1, seconds)) };
}

/** What libFuzzer prints with -print_coverage=1. Only the project's own functions count. */
export function parseReached(text: string): Reached[] {
  const out: Reached[] = [];
  let at: Reached | null = null;
  for (const l of text.split('\n')) {
    const f = /^(?:UN)?COVERED_FUNC: hits: \d+ edges: (\d+)\/(\d+) (.+) (\/\S.*?):(\d+)(?::\d+)?$/.exec(l);
    if (f) {
      const file = path.posix.normalize(f[4]);
      at = file.startsWith('/src/') ? { fn: f[3], file, line: Number(f[5]), covered: Number(f[1]), total: Number(f[2]), unreached: [] } : null;
      if (at) out.push(at);
      continue;
    }
    const u = /^\s+UNCOVERED_PC: (\/\S.*?):(\d+)(?::\d+)?$/.exec(l);
    if (u && at && Number(u[2]) && path.posix.normalize(u[1]) === at.file && !at.unreached.includes(Number(u[2])) && at.unreached.length < 100) at.unreached.push(Number(u[2]));
  }
  for (const f of out) f.unreached.sort((a, b) => a - b);
  return out;
}

const MAX_SEEDS = 2000, MAX_CRASHES = 200, MAX_CORPUS_BYTES = 8_000_000;
/**
 * Runs inside the container. The words of the format come in as one base64 line, then starting inputs as one line each, up to an empty line. What was found goes out the same way,
 * marked with a word the program under test is never told. Without a starting input libFuzzer learns nothing when it works in separate processes.
 */
const FUZZ = `set -u; mark=$1; prog=$2; jobs=$3; secs=$4; rss=$5
mkdir /tmp/c /tmp/a; printf '\\n' > /tmp/c/first; i=0; use=
read -r d; if [ -n "$d" ]; then printf %s "$d" | base64 -d > /tmp/words; use=-dict=/tmp/words; fi
while read -r l && [ -n "$l" ]; do i=$((i+1)); printf %s "$l" | base64 -d > /tmp/c/s$i; done
TMPDIR=/tmp timeout -k 10 -s INT $((secs+60)) "$prog" $use -fork="$jobs" -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 -max_total_time="$secs" -timeout=10 -rss_limit_mb="$rss" -artifact_prefix=/tmp/a/ /tmp/c < /dev/null 1>&2
until=$(($(date +%s)+60))
said() { if [ "$1" = crash ] && [ "$(date +%s)" -lt $until ]; then printf ' '; timeout -k 1 10 "$prog" "$2" 2>&1 < /dev/null | head -c 20000 | base64 -w0; fi; }
out() { while read -r f; do printf '%s %s ' "$mark" "$1"; base64 -w0 "$f"; said "$1" "$f"; echo; done; }
find /tmp/a -name 'crash-*' -size -1000k -printf '%s %p\\n' | sort -n | head -${MAX_CRASHES} | cut -d' ' -f2- | out crash
find /tmp/c -type f -size -100k -printf '%s %p\\n' | sort -n | head -${MAX_SEEDS} | cut -d' ' -f2- | out input
seen() { timeout -k 1 "$1" "$prog" -runs=0 -print_coverage=1 /tmp/c 2>&1 < /dev/null | grep -aE '^(UN)?COVERED_FUNC|^ +UNCOVERED_PC' | head -c 20000000; }
seen 45 > /tmp/w1; printf '%s cover ' "$mark"; base64 -w0 /tmp/w1; echo
seen 20 > /tmp/w2; if [ -s /tmp/w1 ] && [ -s /tmp/w2 ]; then a=$(sed 's/hits: [0-9]* //' /tmp/w1 | sort | cksum); b=$(sed 's/hits: [0-9]* //' /tmp/w2 | sort | cksum); if [ "$a" = "$b" ]; then s=eWVz; else s=bm8=; fi; printf '%s steady %s\\n' "$mark" $s; fi`;

export function fuzzArgs(image: string, name: string, mark: string, program: string, seconds: number, l: NativeLimits): string[] {
  const jobs = Math.max(1, Math.floor(l.cpus)), scratch = Math.max(32, Math.round(l.memoryMb / 4));
  return ['run', '--rm', '-i', '--init', '--name', name, '--network', 'none', '--read-only', '--tmpfs', `/tmp:rw,size=${scratch}m`, '--user', '65534:65534', '--workdir', '/tmp', '--log-driver', 'none',
    '-e', `ASAN_OPTIONS=${ASAN}`, '-e', 'HOME=/tmp', ...lockedDown(l, 256), image, 'bash', '-c', FUZZ, 'fuzz', mark, program, String(jobs), String(seconds), String(Math.max(64, Math.floor((l.memoryMb - scratch) / (jobs + 1))))];
}

/** Copies the source for a container, so the build works on a copy. Files that hold secrets and links that lead outside stay behind. */
export function stage(root: SourceRoot, to: string): { skipped: string[]; scripts: string[] } {
  const base = fs.realpathSync(root.path), skipped: string[] = [], scripts: string[] = [];
  let files = 0, bytes = 0;
  const go = (dir: string, out: string, rel: string, depth: number) => {
    if (depth > 40) return;
    fs.mkdirSync(out, { recursive: true });
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.name === '.git' || e.name === 'node_modules') continue;
      let from = path.join(dir, e.name);
      if (SECRET_FILE.test(e.name)) { skipped.push(r); continue; }
      if (e.isSymbolicLink()) {
        try { from = fs.realpathSync(from); } catch { skipped.push(r); continue; }
        if (!from.startsWith(base + path.sep) || !fs.statSync(from).isFile() || SECRET_FILE.test(path.basename(from))) { skipped.push(r); continue; }
      } else if (e.isDirectory()) { go(from, path.join(out, e.name), r, depth + 1); continue; } else if (!e.isFile()) continue;
      bytes += fs.statSync(from).size;
      if (++files > 60_000 || bytes > 1_000_000_000) throw new Error('This source is too large to copy (60,000 files or 1 GB).');
      const data = fs.readFileSync(from);
      const script = data.length > 2 && data[0] === 0x23 && data[1] === 0x21;
      if (script) scripts.push(r);
      // A clone made on Windows may give scripts line endings that stop them running on Linux.
      fs.writeFileSync(path.join(out, e.name), script && data.includes('\r\n') ? data.toString('latin1').replaceAll('\r\n', '\n') : data, script ? 'latin1' : undefined);
    }
  };
  go(base, to, '', 0);
  return { skipped, scripts };
}

/** What one run cost. */
export interface Measured { seconds: number; peakMb: number; /** Minus a signal's number when a signal ended it. */ exitCode: number; timedOut: boolean; output: string }
export interface ScriptResult { exitCode: number | null; output: string; ms: number; timedOut: boolean; files: { name: string; data: Buffer }[] }
export interface Sandbox {
  /** Runs a script where a build left its programs, with these files next to it. */
  script(image: string, script: string, files: { name: string; data: Buffer }[], seconds: number, l: NativeLimits, signal: AbortSignal, /** What it prints, as it comes. */ onText?: (t: string) => void, /** Ends a search early. What it found is still handed over. */ end?: AbortSignal): Promise<ScriptResult>;
  /** One command in a container that stays, where everything can be changed. Each `key` has a container of its own. */
  shell?(key: string, image: string, command: string, files: { name: string; data: Buffer }[], seconds: number, l: NativeLimits, signal: AbortSignal, onText?: (t: string) => void): Promise<RunResult & { fresh: boolean }>;
  closeShells?(key?: string): Promise<void>;
  build(job: BuildJob): Promise<BuildResult>;
  run(image: string, p: Program, input: Buffer, l: NativeLimits, signal: AbortSignal): Promise<RunResult>;
  /** The same, with the time and the memory it took. */
  measure(image: string, p: Program, input: Buffer, l: NativeLimits, signal: AbortSignal): Promise<Measured>;
  /** Looks for inputs that crash a program, for this many seconds. */
  fuzz(image: string, p: Program, seeds: Buffer[], seconds: number, l: NativeLimits, signal: AbortSignal, onStats: (s: FuzzStats) => void, /** Words of the format, as libFuzzer reads them. */ words?: string, /** Ends the search early. What it found so far is still handed over. */ end?: AbortSignal): Promise<FuzzResult>;
  /** Which functions of the project one input reaches. Null when it cannot be measured. */
  reach(image: string, p: Program, input: Buffer, l: NativeLimits, signal: AbortSignal): Promise<Reached[] | null>;
  hasImage(image: string): Promise<boolean>;
  removeImage(image: string): Promise<void>;
}

/** The few rights that installing packages and changing files needs, inside a container that leads nowhere. */
const ROOT = ['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'KILL', 'SETGID', 'SETUID'].flatMap((c) => ['--cap-add', c]);

export class DockerSandbox implements Sandbox {
  /** Delicti's own compilers, made once from the fixed recipe above. */
  private async tools(signal: AbortSignal) {
    const up = await docker(['version', '--format', '{{.Server.Os}}'], { timeoutMs: 20_000 });
    if (up.code !== 0) throw new Error('Docker is not running. Start it, then try again.');
    if (!up.output.includes('linux')) throw new Error('Docker is set to Windows containers. Switch it to Linux containers, then try again.');
    if (!(await this.hasImage(TOOLS_IMAGE))) await must(['build', '-q', '-t', TOOLS_IMAGE, ...LABEL, '-'], { input: TOOLS, timeoutMs: 20 * 60_000, signal });
  }

  async hasImage(image: string) { return (await docker(['image', 'inspect', '-f', 'ok', image], { timeoutMs: 20_000 })).code === 0; }
  async removeImage(image: string) { await docker(['image', 'rm', image], { timeoutMs: 60_000 }); }

  async build(job: BuildJob): Promise<BuildResult> {
    const id = randomBytes(5).toString('hex'), l = job.limits;
    const net = `delicti-net-${id}`, proxy = `delicti-proxy-${id}`, box = `delicti-build-${id}`, image = `delicti-target:${id}`;
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-build-'));
    const kill = () => { void docker(['kill', box], { timeoutMs: 20_000 }).catch(() => {}); };
    let log = '', watch: ReturnType<typeof setInterval> | undefined, skipped: string[] = [];
    const fail = async (why: string): Promise<BuildResult> => ({ ok: false, why, log, image: null, skipped, refused: await this.refused(proxy) });
    try {
      await this.tools(job.signal);
      const staged = stage(job.source, path.join(tmp, 'src'));
      skipped = staged.skipped;
      fs.mkdirSync(path.join(tmp, 'delicti'));
      for (const [name, text] of Object.entries(job.files)) {
        const at = path.join(tmp, 'delicti', name);
        fs.mkdirSync(path.dirname(at), { recursive: true });
        fs.writeFileSync(at, text);
      }
      fs.writeFileSync(path.join(tmp, 'scripts'), staged.scripts.map((s) => `/src/${s}\0`).join(''));
      if (job.signal.aborted) return await fail('Stopped.');

      await must(['network', 'create', '--internal', ...LABEL, net]);
      await must(['run', '-d', '--name', proxy, ...LABEL, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only', '--memory', '128m', '--pids-limit', '64', '--user', '65534:65534', TOOLS_IMAGE, 'python3', '-I', '-c', PROXY, ...job.hosts]);
      await must(['network', 'connect', '--alias', 'proxy', net, proxy]);
      // Installing packages needs root inside the container and these few rights. It is still a container with no way out but the proxy.
      await must(['create', '--name', box, '--network', net, '--dns', '127.0.0.1', ...lockedDown(l, 1024), ...ROOT, job.base ?? TOOLS_IMAGE, 'sleep', 'infinity']);
      for (const d of job.base ? ['delicti'] : ['src', 'delicti', 'scripts']) await must(['cp', path.join(tmp, d), `${box}:/${d}`], { timeoutMs: 300_000 });
      await must(['start', box]);
      if (!job.base) await must(['exec', box, 'bash', '-c', 'xargs -0 -r chmod +x < /scripts; rm -f /scripts']);
      // A second copy for a build without the memory checker, next to the one with it.
      if (/\bplain\b/.test(job.script)) await must(['exec', box, 'bash', '-c', 'test -e /plain || cp -a /src /plain'], { timeoutMs: 300_000 });

      let why = '';
      watch = setInterval(() => {
        void docker(['container', 'inspect', '--size', '-f', '{{.SizeRw}}', box], { timeoutMs: 30_000 }).then((r) => { if (Number(r.output) > l.diskMb * 1_000_000 && !why) { why = `The build used more than its ${l.diskMb} MB of disk.`; kill(); } }).catch(() => {});
      }, 5000);
      const via = 'http://proxy:8899';
      const env = { http_proxy: via, https_proxy: via, HTTP_PROXY: via, HTTPS_PROXY: via, CC: 'clang', CXX: 'clang++', CFLAGS, CXXFLAGS: CFLAGS, FUZZER: '-fsanitize=address,fuzzer', ASAN_OPTIONS: ASAN, DEBIAN_FRONTEND: 'noninteractive', DEB_BUILD_MAINT_OPTIONS: 'optimize=-lto' };
      const ran = await docker(['exec', '-i', '--workdir', '/src', ...Object.entries(env).flatMap(([k, v]) => ['-e', `${k}=${v}`]), box, 'bash', '-euo', 'pipefail', '-c', job.script], { timeoutMs: l.buildMinutes * 60_000, signal: job.signal, onTimeout: kill, onText: job.onText });
      clearInterval(watch);
      log = ran.output;
      if (job.signal.aborted) return await fail('Stopped.');
      if (why) return await fail(why);
      // What a failed build got done is kept, so that the next one can go on from there.
      const stopped = async (text: string): Promise<BuildResult> => { const r = await fail(text); const kept = await docker(['commit', '--change', 'LABEL dev.delicti=1', box, image], { timeoutMs: 300_000, signal: job.signal }).catch(() => null); return { ...r, image: kept?.code === 0 ? image : null }; };
      if (ran.timedOut) return await stopped(`The build took more than its ${l.buildMinutes} minutes.`);
      if (ran.code !== 0) return await stopped(ran.code === 137 ? `The build was ended, most likely for using more than its ${l.memoryMb} MB of memory.` : `The build script ended with exit code ${ran.code}.`);
      const missing: string[] = [];
      for (const p of job.programs) if ((await docker(['exec', box, 'test', '-x', p.path], { timeoutMs: 20_000 })).code !== 0) missing.push(p.name);
      const paths = job.programs.filter((p) => missing.includes(p.name)).map((p) => p.path).join(', ');
      if (missing.length === job.programs.length) return await stopped(`The build finished, but there is no program at ${paths}.`);
      const altered = await this.altered(box, new Copies(path.join(tmp, 'src')), job.signal).catch(() => ({}));
      await must(['exec', box, 'bash', '-c', 'chmod -R a+rX /src* /delicti; if [ -e /plain ]; then chmod -R a+rX /plain; fi'], { timeoutMs: 300_000 });
      await must(['stop', '-t', '1', box]);
      await must(['commit', '--change', 'LABEL dev.delicti=1', box, image], { timeoutMs: 600_000 });
      return { ok: true, why: `Built ${job.programs.filter((p) => !missing.includes(p.name)).map((p) => p.name).join(', ')}.${missing.length ? ` There is no program at ${paths}, so ${missing.join(', ')} cannot be used.` : ''}`, missing, log, image, skipped, refused: await this.refused(proxy), altered };
    } finally {
      clearInterval(watch);
      await docker(['rm', '-f', box, proxy], { timeoutMs: 60_000 }).catch(() => {});
      await docker(['network', 'rm', net], { timeoutMs: 60_000 }).catch(() => {});
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }

  /** Which code files the build changed or copied, so that what is seen in them counts for the original. */
  private async altered(box: string, copies: Copies, signal: AbortSignal): Promise<Altered> {
    const read = async (script: string, input?: string) => {
      const out: Buffer[] = []; let size = 0;
      const r = await docker(['exec', '-i', '--workdir', '/src', box, 'bash', '-c', script], { input, timeoutMs: 60_000, signal, onOut: (d) => { if ((size += d.length) < 60_000_000) out.push(d); } });
      return r.code === 0 ? Buffer.concat(out).toString('utf8') : '';
    };
    const names = ['c', 'cc', 'cpp', 'cxx', 'h', 'hh', 'hpp', 'hxx', 'inc'].map((x) => `-iname '*.${x}'`).join(' -o ');
    const files = copies.changed(await read(`find . -name .git -prune -o -type f \\( ${names} \\) -size -4000k -print0 | xargs -0 -r sha256sum`)).slice(0, 300);
    if (!files.length) return {};
    const got = (await read(`while IFS= read -r -d '' f; do base64 -w0 -- "$f"; echo; done`, files.map((f) => `./${f}\0`).join(''))).split('\n');
    return copies.match(new Map(files.map((f, i) => [f, Buffer.from(got[i] ?? '', 'base64')])));
  }

  /** Hosts the build asked for and did not get, so that a failure can be explained. */
  private async refused(proxy: string): Promise<string[]> {
    const r = await docker(['logs', proxy], { timeoutMs: 20_000 }).catch(() => null);
    return r?.code === 0 ? [...new Set([...r.output.matchAll(/^REFUSED ([\w.-]+)/gm)].map((m) => m[1]))].slice(0, 20) : [];
  }

  async fuzz(image: string, p: Program, seeds: Buffer[], seconds: number, l: NativeLimits, signal: AbortSignal, onStats: (s: FuzzStats) => void, words = '', end?: AbortSignal): Promise<FuzzResult> {
    const id = randomBytes(5).toString('hex'), name = `delicti-fuzz-${id}`, mark = randomBytes(16).toString('hex');
    const kill = () => { void docker(['kill', name], { timeoutMs: 20_000 }).catch(() => {}); };
    // As Ctrl-C would: the fuzzer ends, and the rest of the script still collects what it found.
    const finish = () => { void docker(['exec', name, 'bash', '-c', 'for p in /proc/[0-9]*; do if [ "$(cat "$p/comm" 2>/dev/null)" = timeout ]; then kill -INT "${p#/proc/}"; fi; done'], { timeoutMs: 20_000 }).catch(() => {}); };
    end?.addEventListener('abort', finish, { once: true });
    const out: Buffer[] = [];
    let size = 0, recent = '', stats: FuzzStats = { runs: 0, perSecond: 0, reached: 0, inputs: 0, crashes: 0, seconds: 0 }, started = false, told = 0;
    const r = await docker(fuzzArgs(image, name, mark, p.path, seconds, l), {
      input: `${Buffer.from(words).toString('base64')}\n${seeds.filter((s) => s.length).slice(0, MAX_SEEDS).map((s) => s.toString('base64')).join('\n')}\n\n`, timeoutMs: seconds * 1000 + 240_000, signal, onTimeout: kill,
      onOut: (d) => { size += d.length; if (size < 300_000_000) out.push(d); },
      onErr: (d) => {
        recent = (recent + d.toString('utf8')).slice(-20_000);
        const s = parseStats(recent);
        if (!s) return;
        stats = { ...s, lastGain: s.reached > stats.reached ? s.seconds : stats.lastGain ?? 0 }; started = true;
        if (Date.now() - told > 2000) { told = Date.now(); onStats(stats); }
      },
    });
    if (r.code === 125) throw new Error(`Docker could not start the program: ${r.output.trim().slice(-400)}`);
    const found = { crash: [] as FuzzResult['crashes'], input: [] as Buffer[] };
    let kept = 0, reached: Reached[] | null = null;
    for (const line of Buffer.concat(out).toString('latin1').split('\n')) {
      const m = /^(\w{32}) (crash|input|cover|steady) ([\w+/=]*)(?: ([\w+/=]*))?$/.exec(line);
      if (!m || m[1] !== mark) continue;
      const data = Buffer.from(m[3], 'base64');
      if (m[2] === 'steady') stats = { ...stats, steady: data.toString() === 'yes' };
      else if (m[2] === 'cover') { const list = parseReached(data.toString('utf8')); reached = list.length ? list : null; } else if (m[2] === 'crash') found.crash.push({ input: data, output: m[4] === undefined ? null : Buffer.from(m[4], 'base64').toString('utf8') });
      else if ((kept += data.length) <= MAX_CORPUS_BYTES) found.input.push(data);
    }
    return { started, stats, log: r.output, crashes: found.crash, corpus: found.input, reached };
  }

  async reach(image: string, p: Program, input: Buffer, l: NativeLimits, signal: AbortSignal): Promise<Reached[] | null> {
    const name = `delicti-reach-${randomBytes(5).toString('hex')}`, out: Buffer[] = [];
    const kill = () => { void docker(['kill', name], { timeoutMs: 20_000 }).catch(() => {}); };
    await docker(reachArgs(image, name, p, l), { input, timeoutMs: l.replaySeconds * 1000 + 3000, signal, onTimeout: kill, onOut: (d) => { out.push(d); } });
    const list = parseReached(Buffer.concat(out).toString('utf8'));
    return list.length ? list : null;
  }

  private shells = new Map<string, { box: string; net: string; image: string }>();
  async shell(key: string, image: string, command: string, files: { name: string; data: Buffer }[], seconds: number, l: NativeLimits, signal: AbortSignal, onText?: (t: string) => void): Promise<RunResult & { fresh: boolean }> {
    let s = this.shells.get(key);
    if (s && (s.image !== image || (await docker(['container', 'inspect', '-f', '{{.State.Running}}', s.box], { timeoutMs: 20_000 })).output.trim() !== 'true')) { await this.closeShells(key); s = undefined; }
    const fresh = !s;
    if (!s) {
      const id = randomBytes(5).toString('hex'), hours = 12 * 3600;
      s = { box: `delicti-shell-${id}`, net: `delicti-net-${id}`, image };
      this.shells.set(key, s);
      const up = await this.playNet(s.net, hours, signal);
      await must(['run', '-d', '--rm', '--init', '--name', s.box, '--network', up ? `container:${s.net}` : 'none', '--log-driver', 'none', '--workdir', '/src', ...Object.entries({ CC: 'clang', CXX: 'clang++', CFLAGS, CXXFLAGS: CFLAGS, FUZZER: '-fsanitize=address,fuzzer', ASAN_OPTIONS: ASAN }).flatMap(([k, v]) => ['-e', `${k}=${v}`]), ...lockedDown(l, 1024), ...ROOT, image, 'bash', '-c', 'mkdir -p /work; exec sleep "$1"', 'shell', String(hours)], { signal });
    }
    const box = s.box, kill = () => { this.shells.delete(key); void docker(['kill', box, s!.net], { timeoutMs: 20_000 }).catch(() => {}); };
    signal.addEventListener('abort', kill, { once: true });
    try {
      if (files.length) await must(['exec', '-i', box, 'bash', '-c', 'mkdir -p /work; while read -r n d && [ -n "$n" ]; do printf %s "$d" | base64 -d > "/work/$n"; done'], { input: `${files.map((f) => `${f.name} ${f.data.toString('base64')}`).join('\n')}\n\n`, signal });
      const r = await docker(['exec', box, 'timeout', '-k', '2', String(seconds), 'bash', '-c', command.replace(/\r\n/g, '\n')], { timeoutMs: (seconds + 15) * 1000, signal, onTimeout: kill, onText });
      const size = Number((await docker(['container', 'inspect', '--size', '-f', '{{.SizeRw}}', box], { timeoutMs: 60_000 })).output);
      if (size > l.diskMb * 1_000_000) { kill(); return { exitCode: null, output: `${r.output}\n(It used more than its ${l.diskMb} MB of disk, so this shell was closed.)`, ms: r.ms, timedOut: false, fresh }; }
      const timedOut = r.timedOut || r.code === 124;
      return { exitCode: timedOut ? null : r.code, output: r.output, ms: r.ms, timedOut, fresh };
    } finally { signal.removeEventListener('abort', kill); }
  }
  /** Shells that are being removed. Who closes them again waits for these too, so that Delicti does not end before they are gone. */
  private closing: Promise<unknown> = Promise.resolve();
  async closeShells(key?: string) {
    const gone = [...this.shells].filter(([k]) => key === undefined || k === key);
    for (const [k] of gone) this.shells.delete(k);
    if (gone.length) this.closing = Promise.all([this.closing, docker(['rm', '-f', ...gone.flatMap(([, s]) => [s.box, s.net])], { timeoutMs: 60_000 }).catch(() => {})]);
    await this.closing;
  }
  /** Starts the container that holds the four hosts, and waits until they are there. */
  private async playNet(net: string, seconds: number, signal: AbortSignal): Promise<boolean> {
    if ((await docker(netArgs(net, seconds), { timeoutMs: 20_000, signal })).code !== 0) return false;
    for (let i = 0; i <= 20; i++) { if ((await docker(['logs', net], { timeoutMs: 10_000 })).output.includes('ready')) return true; await new Promise((d) => setTimeout(d, 100)); }
    return false;
  }

  async script(image: string, script: string, files: { name: string; data: Buffer }[], seconds: number, l: NativeLimits, signal: AbortSignal, onText?: (t: string) => void, end?: AbortSignal): Promise<ScriptResult> {
    const id = randomBytes(5).toString('hex'), name = `delicti-script-${id}`, mark = randomBytes(16).toString('hex'), out: Buffer[] = [], text: string[] = [];
    const kill = () => { void docker(['kill', name], { timeoutMs: 20_000 }).catch(() => {}); };
    let size = 0;
    const take = (d: Buffer) => { if ((size += d.length) < 40_000_000) out.push(d); };
    const input = [{ name: '.script', data: Buffer.from(script.replace(/\r\n/g, '\n')) }, ...files].map((f) => `${f.name} ${f.data.toString('base64')}`).join('\n');
    const net = `delicti-net-${id}`, ready = await this.playNet(net, seconds + 60, signal);
    end?.addEventListener('abort', () => { void docker(['exec', name, 'touch', '/tmp/live-stop'], { timeoutMs: 20_000 }).catch(() => {}); }, { once: true });
    // The files it hands back come marked in the same stream. They are not something it printed.
    let line = '';
    const show = onText && ((t: string) => { const all = (line + t).split('\n'); line = all.pop()!; const text = all.filter((x) => !x.includes(mark)); if (text.length) onText(`${text.join('\n')}\n`); });
    const r = await docker(scriptArgs(image, name, mark, seconds, l, ready ? net : undefined), { input: `${input}\n\n`, timeoutMs: (seconds + 15) * 1000, signal, onTimeout: kill, onOut: take, onText: show }).finally(() => { void docker(['rm', '-f', net], { timeoutMs: 20_000 }).catch(() => {}); });
    if (!ready) text.push('(The addresses 10.9.0.1 to 4 could not be set up, only localhost works.)');
    if (r.code === 125) throw new Error(`Docker could not start the script: ${r.output.trim().slice(-400)}`);
    const back: ScriptResult['files'] = [];
    for (const line of Buffer.concat(out).toString('utf8').split('\n')) { const m = new RegExp(`^${mark} (\\S+) ([\\w+/=]*)$`).exec(line); if (m) back.push({ name: m[1], data: Buffer.from(m[2], 'base64') }); else text.push(line); }
    const timedOut = r.timedOut || r.code === 124;
    return { exitCode: timedOut ? null : r.code, output: `${text.join('\n').trim()}${r.output.trim() ? `\n--- error output ---\n${r.output.trim()}` : ''}`, ms: r.ms, timedOut, files: back };
  }

  async run(image: string, p: Program, input: Buffer, l: NativeLimits, signal: AbortSignal): Promise<RunResult> {
    const name = `delicti-replay-${randomBytes(5).toString('hex')}`;
    const kill = () => { void docker(['kill', name], { timeoutMs: 20_000 }).catch(() => {}); };
    const r = await docker(replayArgs(image, name, p, l), { input, timeoutMs: l.replaySeconds * 1000 + 3000, signal, onTimeout: kill });
    if (r.code === 125) throw new Error(`Docker could not start the program: ${r.output.trim().slice(-400)}`);
    return { exitCode: r.timedOut ? null : r.code, output: r.output, ms: r.ms, timedOut: r.timedOut };
  }

  async measure(image: string, p: Program, input: Buffer, l: NativeLimits, signal: AbortSignal): Promise<Measured> {
    const name = `delicti-replay-${randomBytes(5).toString('hex')}`, mark = randomBytes(12).toString('hex');
    const kill = () => { void docker(['kill', name], { timeoutMs: 20_000 }).catch(() => {}); };
    const r = await docker(measureArgs(image, name, mark, p, l), { input, timeoutMs: l.replaySeconds * 1000 + 15_000, signal, onTimeout: kill });
    if (r.code === 125) throw new Error(`Docker could not start the program: ${r.output.trim().slice(-400)}`);
    const got = parseMeasure(r.output, mark), output = r.output.split('\n').filter((x) => !x.startsWith(mark)).join('\n');
    // Without its line the watcher was ended too, which happens when the container as a whole ran out of memory.
    return got ? { ...got, output } : { seconds: r.ms / 1000, peakMb: r.timedOut ? 0 : l.memoryMb, exitCode: -9, timedOut: r.timedOut, output };
  }
}
