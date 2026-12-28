import fs from 'node:fs';
import path from 'node:path';
import { takeLock } from './lock.js';

/**
 * Delicti was called Balrog until December 2026, and the app keeps its data in a folder with its own name.
 * On the first start under the new name, projects, keys, agent connections and the certificate are copied over. The old folder is left as it was.
 * Returns true when something was copied.
 */
export function bringOldData(oldDir: string, newDir: string): boolean {
  const from = path.join(oldDir, 'projects'), to = path.join(newDir, 'projects');
  if (fs.existsSync(to) || !fs.existsSync(from)) return false;
  const release = takeLock(oldDir);
  if (!release) throw new Error('Balrog, the old name of this app, is still open. Close it and start Delicti again, so your projects can be copied.');
  try {
    // "Local State" holds what is needed to read the saved model keys.
    for (const [was, is] of [['Local State'], ['openrouter.key'], ['anthropic.key'], ['agent.json'], ['mcp-tokens.json'], ['balrog-ca.key', 'delicti-ca.key'], ['balrog-ca.pem', 'delicti-ca.pem'], ['profiles']]) {
      if (fs.existsSync(path.join(oldDir, was))) fs.cpSync(path.join(oldDir, was), path.join(newDir, is ?? was), { recursive: true });
    }
    // Projects go last and appear in one step: if the copy is cut short, the next start does it again.
    const half = path.join(newDir, 'projects.copying');
    fs.rmSync(half, { recursive: true, force: true });
    fs.cpSync(from, half, { recursive: true });
    for (const f of fs.readdirSync(half)) { const n = f.replace(/\.balrog(-wal|-shm|-journal)?$/, '.delicti$1'); if (n !== f) fs.renameSync(path.join(half, f), path.join(half, n)); }
    fs.renameSync(half, to);
    return true;
  } finally { release(); }
}
