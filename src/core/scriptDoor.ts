import http from 'node:http';
import net from 'node:net';
import { randomBytes } from 'node:crypto';
import type { Engine } from './engine.js';
import { looksText } from './httpText.js';
import { callTool } from './mcp.js';

const MAX_BODY = 6 * 1024 * 1024;
/** Headers that are about this hop, not about the target. */
const HOP = /^(proxy-authorization|proxy-connection|connection|keep-alive|transfer-encoding|content-length|expect|x-delicti-[a-z]+)$/i;

/**
 * An HTTP proxy for an agent's own scripts. Python, curl or anything else that takes a proxy sends through it, and every request
 * is checked, limited and recorded exactly like one sent with a tool. Answers come back with secrets hidden, and a hidden
 * secret that is sent back is put in again, so a session works in a script without the script ever holding it.
 */
export class ScriptDoor {
  private server: http.Server | null = null;
  private readonly key = randomBytes(18).toString('hex');
  port: number | null = null;
  constructor(private engine: Engine, private client: string, private ready: () => boolean) {}

  get url() { return `http://delicti:${this.key}@127.0.0.1:${this.port}`; }

  async start() {
    const server = http.createServer((req, res) => { this.handle(req, res).catch((err) => { if (!res.headersSent) this.refuse(res, 502, String((err as Error).message ?? err)); else res.destroy(); }); });
    server.on('connect', (_req, socket: net.Socket) => { socket.on('error', () => {}); socket.end('HTTP/1.1 501 Not here\r\nX-Delicti: blocked\r\nContent-Length: 0\r\n\r\n'); });
    server.on('clientError', (_err, socket) => socket.destroy());
    await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
    this.server = server;
    this.port = (server.address() as net.AddressInfo).port;
  }
  async stop() { const s = this.server; this.server = null; s?.closeAllConnections(); await new Promise<void>((r) => (s ? s.close(() => r()) : r())); }

  private refuse(res: http.ServerResponse, status: number, text: string) {
    res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', 'x-delicti': 'blocked', ...(status === 407 ? { 'proxy-authenticate': 'Basic realm="delicti"' } : {}) });
    res.end(`Delicti: ${text}\n`);
  }

  private async handle(req: http.IncomingMessage, res: http.ServerResponse) {
    if (req.headers['proxy-authorization'] !== `Basic ${Buffer.from(`delicti:${this.key}`).toString('base64')}`) return this.refuse(res, 407, 'use the whole address that the "via" command prints.');
    if (!this.ready()) return this.refuse(res, 503, 'no test is open.');
    const m = /^http:\/\/([^/?#]+)([^#]*)$/i.exec(req.url ?? '');
    if (!m) return this.refuse(res, 400, 'this is a proxy for http addresses. Send https ones with the send command.');
    const u = new URL(`http://${m[1]}`), one = (n: string) => { const v = req.headers[n]; return Array.isArray(v) ? v[0] : v; };
    const parts: Buffer[] = [];
    let size = 0;
    for await (const c of req) { size += (c as Buffer).length; if (size > MAX_BODY) return this.refuse(res, 413, 'the body is larger than 6 MB.'); parts.push(c as Buffer); }
    const body = Buffer.concat(parts), text = !body.length || (looksText(body) && Buffer.from(body.toString('utf8')).equals(body));
    const lines = [`${req.method} ${m[2].startsWith('/') ? m[2] : `/${m[2]}`} HTTP/1.1`];
    for (let i = 0; i < req.rawHeaders.length; i += 2) if (!HOP.test(req.rawHeaders[i])) lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
    lines.push('Connection: close');
    if (body.length) lines.push(`Content-Length: ${body.length}`);
    const lead = Number(one('x-delicti-lead')), wait = Number(one('x-delicti-timeout'));
    const out = await callTool(this.engine, this.client, 'script_send', {
      target: { scheme: 'http', host: u.hostname, port: Number(u.port) || 80 }, raw: `${lines.join('\r\n')}\r\n\r\n${text ? body.toString('utf8') : ''}`,
      ...(text ? {} : { bodyBase64: body.toString('base64') }), ...(one('x-delicti-as') ? { as: one('x-delicti-as') } : {}), ...(wait > 0 ? { timeoutMs: Math.min(300_000, Math.round(wait * 1000)) } : {}),
      reason: one('x-delicti-reason') ?? 'Sent by a script', ...(lead > 0 ? { leadId: lead } : {}),
    }) as { status: string; message?: string; approvalId?: number; result?: { id: number; status: number | null; head: string; text: string | null; base64: string | null; error: string | null; stopped: string | null; hidden: boolean } };
    if (out.status !== 'ok' || !out.result) return this.refuse(res, 403, `${out.message ?? out.status}${out.approvalId ? ` A person can allow it: approve request ${out.approvalId}. Send this one with the send command and --approval.` : ''}`);
    const r = out.result;
    res.setHeader('x-delicti-request', String(r.id));
    // No answer from the target is no answer for the script either, so that its own error handling works.
    if (r.status === null) { res.writeHead(504, { 'content-type': 'text/plain; charset=utf-8', 'x-delicti': r.stopped ? 'app-stopped' : 'no-answer' }); res.end(`Delicti: request ${r.id} got no answer. ${r.stopped ?? r.error ?? ''}\n`); return; }
    const data = r.base64 !== null ? Buffer.from(r.base64, 'base64') : Buffer.from(r.text ?? '', 'utf8');
    for (const line of r.head.split(/\r?\n/).slice(1)) {
      const i = line.indexOf(':'), name = line.slice(0, i).trim(), value = line.slice(i + 1).trim();
      if (i < 1 || /^(connection|keep-alive|transfer-encoding|content-encoding|content-length|trailer|upgrade)$/i.test(name)) continue;
      try { if (/^set-cookie$/i.test(name)) res.appendHeader(name, value); else res.setHeader(name, value); } catch { /* A header Node will not write is left out. */ }
    }
    if (r.hidden) res.setHeader('x-delicti-hidden', 'secrets in this data were replaced, so a program may not open it');
    res.setHeader('content-length', data.length);
    res.writeHead(r.status);
    res.end(req.method === 'HEAD' ? undefined : data);
  }
}
