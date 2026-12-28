// Installs the finished npm package in an empty folder and uses it on a small app, the way a new user would.
// Something can work in this repository and still be broken in the package. Run: npm run check:package
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'delicti-package-'));
const env = { ...process.env, DELICTI_HOME: path.join(dir, 'home') };
for (const k of Object.keys(env)) if (/^npm_/i.test(k) && k.toLowerCase() !== 'npm_execpath') delete env[k];
const npm = (args, cwd) => execFileSync('npm', args, { cwd, env, encoding: 'utf8', shell: process.platform === 'win32', stdio: ['ignore', 'pipe', 'inherit'] });

npm(['run', 'build:cli'], process.cwd());
npm(['pack', '--ignore-scripts', '--pack-destination', process.platform === 'win32' ? JSON.stringify(dir) : dir], process.cwd());
const app = path.join(dir, 'empty');
fs.mkdirSync(app);
const file = fs.readdirSync(dir).find((f) => f.endsWith('.tgz'));
npm(['install', '--no-audit', '--no-fund', `../${file}`], app);

const bin = path.join(app, 'node_modules', '@caplanmaor', 'delicti', 'bin', 'delicti.mjs');
const run = (args, want, exit = 0) => {
  const r = spawnSync(process.execPath, [bin, ...args], { cwd: app, env, encoding: 'utf8', timeout: 60000 });
  const out = r.stdout + r.stderr;
  if (r.status !== exit || !want.test(out)) throw new Error(`"delicti ${args.join(' ')}" gave exit code ${r.status}, wanted ${exit} and ${want}:\n${out}`);
  console.log(`ok  delicti ${args.join(' ')}`);
};
// A process of its own: the commands here are run one at a time and would block a server in this one.
const { spawn } = await import('node:child_process');
const probe = http.createServer().listen(0, '127.0.0.1');
await new Promise((r) => probe.once('listening', r));
const { port } = probe.address();
await new Promise((r) => probe.close(r));
const server = spawn(process.execPath, ['-e', `require('http').createServer((q,s)=>s.end('hello from the app')).listen(${port},'127.0.0.1')`], { stdio: 'ignore' });
try {
  await new Promise((r) => setTimeout(r, 700));
  const { version } = JSON.parse(fs.readFileSync('package.json', 'utf8'));
  run(['version'], new RegExp(version.replaceAll('.', '\\.')));
  run(['help'], /start/);
  run(['guide'], /./);
  run(['start', 'https://example.com'], /npx @caplanmaor\/delicti/, 3);
  run(['start', `http://127.0.0.1:${port}`], /./);
  run(['send', 'GET', '/'], /200/);
  run(['report', '--out', 'report.md'], /./);
  if (!fs.existsSync(path.join(app, 'report.md'))) throw new Error('No report was written.');
} finally {
  spawnSync(process.execPath, [bin, 'stop'], { cwd: app, env, timeout: 30000 });
  server.kill();
}
fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
console.log('The package works in an empty folder.');
