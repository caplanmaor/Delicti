import type { Engine } from './engine.js';
import { inScope, SAFE_METHODS } from './scope.js';
import { endpointOf } from './leads.js';

/** How many different unlinked addresses count as having looked for hidden ones. */
const MIN_GUESSES = 8;
const ACCOUNT = /^(me|self|profile|account|user|member|customer|settings|preferences)s?$/i;
const PRIVILEGE = /["']?\b(roles?|is_?admin|admin|is_?staff|permissions?|plan|tier|groups?|access_?level)["']?\s*[:=]/i;

export interface Skipped { short: string; tell: string }

/**
 * Checks a thorough run must have made that the map cannot show as missing, because it lists only what was already found.
 * Judged from the requests that were sent, never from what the agent says.
 */
export function skippedChecks(e: Engine): Skipped[] {
  const out: Skipped[] = [];
  const sent = e.store.listRequests({ limit: 20_000 }).filter((r) => inScope(e.scope, `${r.scheme}://${r.host}:${r.port}${r.path}`));
  const byAgent = sent.filter((r) => r.author.startsWith('agent:'));

  for (const host of new Set(sent.filter((r) => r.status !== null && r.status !== 404).map((r) => `${r.host}:${r.port}`))) {
    const guesses = new Set(byAgent.filter((r) => `${r.host}:${r.port}` === host && (r.source === 'bulk' || r.status === 404)).map((r) => endpointOf(r.path)));
    if (guesses.size < MIN_GUESSES) out.push({
      short: `hidden addresses on ${host} not looked for`,
      tell: `You have not looked for addresses that no page links to on ${host}. Run one Bulk Sender attack over at least ${MIN_GUESSES} likely paths built from the names this app already uses, signed in as a test user, and look into every one that answers differently.`,
    });
  }

  const ids = e.identities;
  const records = new Map<string, { host: string; path: string; user: string }>();
  for (const r of sent) {
    if (r.method !== 'GET' || !r.identity || !ids[r.identity] || r.status === null || r.status < 200 || r.status > 299) continue;
    const path = r.path.split('?')[0];
    if (!path.split('/').some((s) => ACCOUNT.test(s))) continue;
    const key = `${r.host}:${r.port} ${endpointOf(path)}`;
    if (records.has(key)) continue;
    const mine = ids[r.identity].markers.filter((m) => m.length >= 3);
    const others = Object.entries(ids).filter(([n]) => n !== r.identity).flatMap(([, i]) => i.markers).filter((m) => m.length >= 3 && !mine.includes(m));
    const text = e.store.getRequest(r.id)?.respBody.toString('utf8') ?? '';
    if (/^\s*\{/.test(text) && mine.some((m) => text.includes(m)) && !others.some((m) => text.includes(m))) records.set(key, { host: `${r.host}:${r.port}`, path, user: r.identity });
  }
  const tried = new Set(byAgent.filter((r) => !SAFE_METHODS.has(r.method) && PRIVILEGE.test(e.store.getRequest(r.id)?.reqBody.toString('utf8') ?? ''))
    .map((r) => `${r.host}:${r.port} ${endpointOf(r.path)} ${r.method}`));
  for (const [key, rec] of [...records].slice(0, 5)) {
    const missing = ['PUT', 'PATCH'].filter((m) => !tried.has(`${key} ${m}`));
    if (missing.length) out.push({
      short: `extra fields on ${rec.path} not tried`,
      tell: `As ${rec.user}, send ${missing.join(' and ')} to ${rec.path} (${rec.host}) with one field they were not offered, such as role, then read the record again to see whether it stuck. If it did, record the claim on a lead and set the old value back.`,
    });
  }
  return out;
}
