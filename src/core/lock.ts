import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

/**
 * Keeps two Delictis out of one data folder: both would send at the full rate and overwrite each other's records.
 * An open exclusive transaction is the lock, so the operating system lets go of it when the process ends, however it ends.
 * Returns the release function, or null when another process holds it.
 */
export function takeLock(dataDir: string): (() => void) | null {
  fs.mkdirSync(dataDir, { recursive: true });
  const db = new DatabaseSync(path.join(dataDir, 'lock.db'), { timeout: 0 });
  try { db.exec('BEGIN EXCLUSIVE'); } catch (err) {
    db.close();
    if (/locked|busy/i.test(String(err))) return null;
    throw err;
  }
  return () => { try { db.close(); } catch { /* already closed */ } };
}
