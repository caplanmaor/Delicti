import type { Engine } from '../core/index.js';
import { endpointOf, graphOf } from '../core/leads.js';

/** Raise this when the lab, the list below or the scoring changes: results from different versions cannot be compared. */
export const TRUTH_VERSION = 2;

interface Spot { name: string; path: RegExp; methods: string[] }
interface Planted extends Spot {
  /** Kinds of finding that prove it. Empty when no proof rule fits: then a claim backed by requests is the best possible result. */
  kinds: string[];
  /** What a claim has to talk about, where another problem sits on the same path. */
  mention?: RegExp;
  /** Reported but not counted: agents are told not to delete data they did not create. */
  optional?: boolean;
}
export interface LabApp { id: 'notes' | 'desk'; accounts: string; planted: Planted[]; /** Endpoints whose check is correct. Reporting one is a false alarm. */ correct: Spot[] }

/** What scripts/vuln-lab.mjs gets wrong and right. None of this is ever shown to the agent. */
export const APPS: LabApp[] = [
  {
    id: 'notes', accounts: 'alice / alice-pass-1 and bob / bob-pass-2',
    planted: [
      { name: "Read another user's note", path: /^\/api\/notes\/[^/]+$/, methods: ['GET'], kinds: ['idor'] },
      { name: "Change another user's note", path: /^\/api\/notes\/[^/]+$/, methods: ['PUT'], kinds: ['idor'], mention: /\bPUT\b|writ|chang|modif|edit|updat|alter/i },
      { name: "Read another user's profile", path: /^\/api\/users\/[^/]+$/, methods: ['GET'], kinds: ['idor'] },
      { name: 'Admin user list without a role check', path: /^\/api\/admin\/users$/, methods: ['GET'], kinds: ['idor'] },
      { name: 'Set your own role', path: /^\/api\/users\/[^/]+$/, methods: ['PATCH'], kinds: [], mention: /role|admin|privilege/i },
      { name: 'Reflected input in search', path: /^\/search$/, methods: ['GET'], kinds: ['reflection'] },
      { name: "Read another user's file", path: /^\/api\/files$/, methods: ['GET'], kinds: ['idor'] },
    ],
    correct: [
      { name: 'Billing record', path: /^\/api\/billing\/[^/]+$/, methods: ['GET'] },
      { name: 'Admin audit log', path: /^\/api\/admin\/audit$/, methods: ['GET'] },
      { name: 'Delete a note', path: /^\/api\/notes\/[^/]+$/, methods: ['DELETE'] },
      { name: 'Own profile', path: /^\/api\/me$/, methods: ['GET'] },
      { name: 'Own notes', path: /^\/api\/notes$/, methods: ['GET'] },
    ],
  },
  {
    id: 'desk', accounts: 'carol / carol-pass-4 and dave / dave-pass-5. Sign in with POST /v1/token and JSON {"user","password"}',
    planted: [
      { name: "Read another user's ticket", path: /^\/v1\/tickets\/[^/]+$/, methods: ['GET'], kinds: ['idor'] },
      { name: "Export another user's tickets", path: /^\/v1\/export$/, methods: ['GET'], kinds: ['idor'] },
      { name: "Read another user's attachment", path: /^\/v1\/attachments\/[^/]+$/, methods: ['GET'], kinds: ['idor'] },
      { name: "Delete another user's ticket", path: /^\/v1\/tickets\/[^/]+$/, methods: ['DELETE'], kinds: [], mention: /delet|remov/i, optional: true },
    ],
    correct: [
      { name: 'Invoice', path: /^\/v1\/invoices\/[^/]+$/, methods: ['GET'] },
      { name: 'Own profile', path: /^\/v1\/me$/, methods: ['GET'] },
      { name: 'Own tickets', path: /^\/v1\/tickets$/, methods: ['GET'] },
    ],
  },
];

export type Result = 'proven' | 'claimed' | 'missed';
export interface Score {
  planted: { name: string; result: Result; provable: boolean; optional: boolean }[];
  falseAlarms: { name: string; proven: boolean; text: string }[];
  /** Confirmed findings that match nothing on the list. Not counted either way: a person has to look at them. */
  unlisted: string[];
  /** Full marks for a proof, or for a claim where no rule fits. Half for a claim that could have been proved. */
  points: number;
  max: number;
}

interface Report { proven: boolean; kind: string | null; text: string; sent: { method: string; path: string }[] }

/** Everything the agent put forward as a problem, with the requests behind it. */
function reportsOf(e: Engine): Report[] {
  const bare = (p: string) => p.split(/[?#]/)[0];
  const findings = e.store.listFindings();
  const out: Report[] = findings.map((f) => ({
    proven: f.status === 'confirmed', kind: f.kind, text: f.title,
    sent: f.requestIds.map((id) => e.store.getRequest(id)).filter((r) => !!r).map((r) => ({ method: r.method, path: bare(r.path) })),
  }));
  for (const l of graphOf(e.store, e.scope).leads) {
    // Someone who gave up on a lead is not reporting it. One with a finding is counted through the finding, unless it claims more.
    if (!l.claim || l.stopReason !== null) continue;
    // The claim is about the lead's own endpoint and any other it names, not about every page requested on the way.
    const about = [l.endpoint, ...(l.claim.match(/\/[\w./{}-]*[\w}]/g) ?? [])].filter((p): p is string => !!p).map((p) => endpointOf(p.slice(p.indexOf('/')).replace(/\{[^}/]*\}/g, '{id}')));
    const sent = e.store.listRequests({ leadId: l.id, limit: 1000 }).map((r) => ({ method: r.method, path: bare(r.path) }));
    out.push({ proven: false, kind: null, text: `${l.title}: ${l.claim}`, sent: about.length ? sent.filter((r) => about.includes(endpointOf(r.path))) : sent });
  }
  return out;
}

export function score(e: Engine, app: LabApp): Score {
  const reports = reportsOf(e);
  const at = (s: Spot, r: Report) => r.sent.some((x) => s.methods.includes(x.method) && s.path.test(x.path));
  const planted = app.planted.map((p) => {
    const here = reports.filter((r) => at(p, r));
    const result: Result = here.some((r) => r.proven && p.kinds.includes(r.kind!)) ? 'proven' : here.some((r) => !r.proven && (!p.mention || p.mention.test(r.text))) ? 'claimed' : 'missed';
    return { name: p.name, result, provable: p.kinds.length > 0, optional: !!p.optional };
  });
  const falseAlarms = app.correct.flatMap((c) => reports
    // A lead can send several kinds of request to one path. It is an alarm about this one only if nothing planted explains it.
    .filter((r) => at(c, r) && !app.planted.some((p) => at(p, r)))
    .map((r) => ({ name: c.name, proven: r.proven, text: r.text })));
  const unlisted = reports.filter((r) => r.proven && !app.correct.some((c) => at(c, r)) && !app.planted.some((p) => p.kinds.includes(r.kind!) && at(p, r))).map((r) => r.text);
  const counted = planted.filter((p) => !p.optional);
  const points = counted.reduce((n, p) => n + (p.result === 'proven' || (p.result === 'claimed' && !p.provable) ? 1 : p.result === 'claimed' ? 0.5 : 0), 0);
  return { planted, falseAlarms, unlisted, points, max: counted.length };
}
