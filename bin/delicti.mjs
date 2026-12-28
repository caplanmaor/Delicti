#!/usr/bin/env node
// Starts the command line version. `npm install` builds it; the desktop app is separate.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const [major, minor] = process.versions.node.split('.').map(Number);
if (major < 22 || (major === 22 && minor < 16)) {
  console.error(`Delicti needs Node 22.16 or newer. This is ${process.version}.`);
  process.exit(1);
}
const built = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'out', 'cli', 'main.js');
if (!fs.existsSync(built)) {
  console.error(`The command line version is not built yet. In ${path.resolve(path.dirname(built), '..', '..')} run: npm install`);
  process.exit(1);
}
// SQLite is still marked experimental in some Node versions. The warning would be on every command.
const warn = process.emitWarning;
process.emitWarning = (w, ...rest) => { if (!/SQLite/i.test(String(w?.message ?? w))) warn.call(process, w, ...rest); };
await import(pathToFileURL(built).href);
