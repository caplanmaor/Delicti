import type { Finding } from './types.js';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];
type Rated = Pick<Finding, 'kind' | 'evidence'>;

/** Where a finding starts on the scale, by what was proved. The tester can change it. */
const SUGGESTED: Record<string, Severity> = { idor: 'high', stopped: 'high', stored: 'high', exposure: 'high', reflection: 'medium', redirect: 'low', 'by-hand': 'medium', crash: 'medium', shown: 'medium', leak: 'high', callback: 'medium', 'prompt-leak': 'low' };

/** How bad the memory error is by itself. How an attacker gets to it is not in the trace, so the agent may suggest something else. */
function ofCrash(trace: string): Severity {
  if (/^WRITE of/m.test(trace) || /use-after-free|double-free|caused by a WRITE/.test(trace)) return /zero page/.test(trace) ? 'low' : 'high';
  return /zero page/.test(trace) ? 'low' : 'medium';
}

/** The tester's word first, then the agent's suggestion, then the rule. */
export function rate(f: Rated): { severity: Severity; by: 'tester' | 'agent' | 'rule' } {
  const x = (f.evidence ?? {}) as { severity?: Severity; agent?: { severity?: Severity }; trace?: string };
  if (x.severity) return { severity: x.severity, by: 'tester' };
  if (x.agent?.severity) return { severity: x.agent.severity, by: 'agent' };
  return { severity: f.kind === 'crash' ? ofCrash(x.trace ?? '') : SUGGESTED[f.kind] ?? 'medium', by: 'rule' };
}
export const severityOf = (f: Rated): Severity => rate(f).severity;
