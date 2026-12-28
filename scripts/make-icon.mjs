// Draws the Delicti app icon (the "d" and one bar of the logo on a rounded tile, as in src/renderer/src/logo.tsx) and writes
// resources/icon.png and resources/icon.ico. No image library needed. Run: node scripts/make-icon.mjs
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const out = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'resources');
const TILE = [0x14, 0x1d, 0x45], LETTER = [0xf0, 0xf6, 0xfc], RED = [0xf0, 0x14, 0x2a];
const D = 'M553 165H675L536 503H255C221 503 211 473 226 436L272 322C286 287 317 264 353 264H511ZM480 340.5H389C381 340.5 375 344 372 352L346 416C343 423 346 428.5 355 428.5H445Z';
const BAR = 'M198 319H261L161 497H97.5Z';
const LEFT = 25.3, TOP = -27, SIDE = 722; // the square of the logo's drawing that the tile covers

/** The outlines of an SVG path that uses only M, L, H, V, C and Z, with curves cut into short lines. */
function outlines(d) {
  const out = []; let p = [0, 0], cur;
  for (const [, c, args] of d.matchAll(/([MLHVCZ])([^MLHVCZ]*)/g)) {
    const n = (args.match(/-?[\d.]+/g) ?? []).map(Number);
    if (c === 'M') out.push(cur = [p = [n[0], n[1]]]);
    for (let i = c === 'M' ? 2 : 0; i < n.length;) {
      if (c === 'H') cur.push(p = [n[i++], p[1]]);
      else if (c === 'V') cur.push(p = [p[0], n[i++]]);
      else if (c === 'C') {
        const q = [p, [n[i], n[i + 1]], [n[i + 2], n[i + 3]], [n[i + 4], n[i + 5]]]; i += 6;
        for (let k = 1; k <= 24; k++) { const t = k / 24, u = 1 - t; cur.push([0, 1].map((a) => u ** 3 * q[0][a] + 3 * u * u * t * q[1][a] + 3 * u * t * t * q[2][a] + t ** 3 * q[3][a])); }
        p = q[3];
      } else cur.push(p = [n[i++], n[i++]]);
    }
  }
  return out;
}
/** Whether a point is inside. Where a line crosses the outlines is worked out once per height, as a row asks for the same few. */
function filled(shape) {
  const rows = new Map();
  const crossings = (y) => { const xs = []; for (const o of shape) for (let i = 0, j = o.length - 1; i < o.length; j = i++) { const [ax, ay] = o[i], [bx, by] = o[j]; if (ay > y !== by > y) xs.push(((bx - ax) * (y - ay)) / (by - ay) + ax); } rows.set(y, xs); return xs; };
  return (x, y) => { let n = 0; for (const c of rows.get(y) ?? crossings(y)) if (x < c) n++; return n % 2 === 1; };
}
const letter = filled(outlines(D)), bar = filled(outlines(BAR));

/** Coverage of one pixel by a shape, from a 4x4 grid of samples. */
const cover = (x, y, inside) => { let n = 0; for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) if (inside(x + (i + 0.5) / 4, y + (j + 0.5) / 4)) n++; return n / 16; };

function draw(size) {
  const px = Buffer.alloc(size * size * 4);
  const r = size * 0.225; // corner radius of the tile
  const tile = (x, y) => { const dx = Math.max(r - x, x - (size - r), 0), dy = Math.max(r - y, y - (size - r), 0); return dx * dx + dy * dy <= r * r; };
  const on = (shape) => (x, y) => shape(LEFT + (x / size) * SIDE, TOP + (y / size) * SIDE);
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
    const a = cover(x, y, tile), w = cover(x, y, on(letter)), r1 = cover(x, y, on(bar)), o = (y * size + x) * 4;
    for (let c = 0; c < 3; c++) px[o + c] = Math.round(TILE[c] * (1 - w - r1) + LETTER[c] * w + RED[c] * r1);
    px[o + 3] = Math.round(a * 255);
  }
  return px;
}

const crcTable = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc = (buf) => { let c = 0xffffffff; for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
const chunk = (type, data) => { const len = Buffer.alloc(4); len.writeUInt32BE(data.length); const body = Buffer.concat([Buffer.from(type), data]); const sum = Buffer.alloc(4); sum.writeUInt32BE(crc(body)); return Buffer.concat([len, body, sum]); };

function png(size) {
  const px = draw(size);
  const rows = Buffer.alloc(size * (size * 4 + 1));
  for (let y = 0; y < size; y++) px.copy(rows, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  const head = Buffer.alloc(13); head.writeUInt32BE(size, 0); head.writeUInt32BE(size, 4); head[8] = 8; head[9] = 6;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', head), chunk('IDAT', zlib.deflateSync(rows, { level: 9 })), chunk('IEND', Buffer.alloc(0))]);
}

fs.mkdirSync(out, { recursive: true });
fs.writeFileSync(path.join(out, 'icon.png'), png(512));
const sizes = [16, 24, 32, 48, 64, 128, 256];
const images = sizes.map(png);
const dir = Buffer.alloc(6 + 16 * sizes.length);
dir.writeUInt16LE(1, 2); dir.writeUInt16LE(sizes.length, 4);
let offset = dir.length;
sizes.forEach((s, i) => {
  const e = 6 + 16 * i;
  dir[e] = s === 256 ? 0 : s; dir[e + 1] = s === 256 ? 0 : s;
  dir.writeUInt16LE(1, e + 4); dir.writeUInt16LE(32, e + 6);
  dir.writeUInt32LE(images[i].length, e + 8); dir.writeUInt32LE(offset, e + 12);
  offset += images[i].length;
});
fs.writeFileSync(path.join(out, 'icon.ico'), Buffer.concat([dir, ...images]));
console.log('wrote resources/icon.png and resources/icon.ico');
