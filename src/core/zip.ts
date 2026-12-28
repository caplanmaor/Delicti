import zlib from 'node:zlib';
import { looksText } from './httpText.js';

const MAX_FILES = 200;
const MAX_OUT = 5_000_000;

export const isZip = (b: Buffer) => b.length > 22 && b.readUInt32LE(0) === 0x04034b50;

/**
 * What is inside a zip (an export, a Word or Excel file), as text, or null when it is not one that can be read.
 * The zip comes from the target, so nothing in it is trusted: the number of files and the unpacked size are both limited.
 */
export function zipText(b: Buffer): string | null {
  if (!isZip(b)) return null;
  let end = -1;
  for (let i = b.length - 22; i >= 0 && i >= b.length - 22 - 65_535; i--) if (b.readUInt32LE(i) === 0x06054b50) { end = i; break; }
  if (end < 0) return null;
  const count = b.readUInt16LE(end + 10);
  let at = b.readUInt32LE(end + 16), left = MAX_OUT;
  const out: string[] = [];
  try {
    for (let n = 0; n < count; n++) {
      if (n === MAX_FILES) { out.push(`--- ${count - n} more files not shown`); break; }
      if (b.readUInt32LE(at) !== 0x02014b50) return null;
      const method = b.readUInt16LE(at + 10), packed = b.readUInt32LE(at + 20), size = b.readUInt32LE(at + 24);
      const nameLen = b.readUInt16LE(at + 28), local = b.readUInt32LE(at + 42);
      const name = b.subarray(at + 46, at + 46 + nameLen).toString('utf8').replace(/[\x00-\x1f]/g, '?');
      const locked = (b.readUInt16LE(at + 8) & 1) === 1;
      at += 46 + nameLen + b.readUInt16LE(at + 30) + b.readUInt16LE(at + 32);
      if (name.endsWith('/')) continue;
      const from = local + 30 + b.readUInt16LE(local + 26) + b.readUInt16LE(local + 28);
      const raw = b.subarray(from, from + packed);
      let data: Buffer | null = null;
      if (!locked && size <= left) {
        // The size written in the zip may be a lie, so the limit holds while unpacking too.
        try { data = method === 0 ? raw : method === 8 ? zlib.inflateRawSync(raw, { maxOutputLength: Math.max(1, left) }) : null; } catch { data = null; }
      }
      if (data) left -= data.length;
      out.push(`--- ${name} (${size} bytes)${locked ? ', locked with a password' : !data ? ', not unpacked' : looksText(data) ? `\n${data.toString('utf8')}` : ', binary'}`);
    }
  } catch { return null; }
  return `[zip file, ${b.length} bytes, with ${count} file${count === 1 ? '' : 's'} inside]\n${out.join('\n')}`;
}

/** A body with its data readable: a zip as the text inside it, anything else unchanged. */
export function readable(body: Buffer): Buffer {
  const text = zipText(body);
  return text === null ? body : Buffer.from(text, 'utf8');
}
