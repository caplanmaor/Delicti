import { useEffect, useState, type ReactNode } from 'react';
import { act, isAgent, time, useLive, type Nav } from '../api';
import { RefChip, Verdict } from './shared';
import { Icon, IconButton } from '../icons';

/** What the map knows about an area of the code, next to what it knows about every lead. */
export interface AreaInfo { source: string; file: string; fn: string | null; state: 'not started' | 'working' | 'fuzzing' | 'open' | 'closed'; rounds: number; minutes: number; inputs: number; replays: number; reached: { covered: number; total: number } | null; again: boolean }
interface AreaRow extends Omit<AreaInfo, 'again' | 'minutes' | 'inputs' | 'replays'> {
  again: string[];
  id: number; parentId: number | null; title: string; author: string; reach: string; priority: string;
  open: { n: number; question: string } | null; crashedIn: number | null; learned: string | null; untried: string | null; tested: 'sound' | 'weak' | 'broken' | null;
  ran: { fuzzRuns: number; minutes: number; inputs: number; replays: number; crashes: number };
  findings: { id: number; status: string; title: string }[];
}

const n = (count: number, one: string, many = `${one}s`) => `${count.toLocaleString('en')} ${count === 1 ? one : many}`;
const STATE: Record<AreaInfo['state'], { label: string; icon: string }> = {
  'not started': { label: 'Not started', icon: 's-untested' }, working: { label: 'Being worked on', icon: 's-testing' }, fuzzing: { label: 'Fuzzing now', icon: 's-testing' },
  open: { label: 'Open', icon: 's-evidence' }, closed: { label: 'Closed', icon: 's-dead' },
};
export const areaLook = (a: Pick<AreaInfo, 'state' | 'minutes' | 'replays'>) => (a.state === 'closed' && !a.minutes && !a.replays ? { label: 'Closed after reading only', icon: 's-dropped' } : STATE[a.state]);
const GRADE = { sound: ['ok', 'Test program was sound', 'It called the code as a real user would, and inputs got into it.'], weak: ['warn', 'Test program was weak', 'It ran, but reached little of the code or repeated itself.'], broken: ['err', 'Test program was broken', 'It did not test this code, so nothing found means nothing.'] } as const;

/** How much of the code ran. A number and a bar, because "3 of 90" and "80 of 90" should not look alike. */
function Reach({ r }: { r: { covered: number; total: number } | null }) {
  if (!r) return <span className="muted">Not measured</span>;
  const p = Math.round((r.covered / Math.max(1, r.total)) * 100);
  return <span className="reach" title={`${r.covered} of ${r.total} parts of this code ran in the best run`}><span className="rbar"><span style={{ width: `${p}%` }} /></span>{p}%</span>;
}

const clock = (seconds: number) => `${Math.floor(seconds / 60)}:${String(Math.floor(seconds % 60)).padStart(2, '0')}`;

/** What runs right now, with a way to stop it. */
function Running({ onArea }: { onArea: (id: number) => void }) {
  const [builds] = useLive<any[]>(() => act('native.builds'), ['native']);
  const [runs] = useLive<any[]>(() => act('native.fuzzing'), ['native']);
  const [log, setLog] = useState<number | null>(null);
  const [shown] = useLive<any>(() => (log ? act('native.builds', { id: log, logLines: 200 }) : Promise.resolve(null)), ['native'], [log]);
  const [now, setNow] = useState(Date.now());
  const busy = [...(builds ?? []).filter((b) => b.status === 'running').map((b) => ({ kind: 'build' as const, b })), ...(runs ?? []).filter((f) => f.status === 'running').map((b) => ({ kind: 'fuzz' as const, b }))];
  useEffect(() => { if (!busy.length) return; const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t); }, [busy.length]);
  const failed = builds?.[0]?.status === 'failed' ? builds[0] : null;
  if (!busy.length && !failed) return null;
  const stop = (kind: 'build' | 'fuzz', id: number) => { if (kind === 'build' || window.confirm('Stop this fuzzing run? What it found so far is lost.')) act('native.stop', kind === 'build' ? { buildId: id } : { fuzzId: id }).catch(() => {}); };
  return (
    <div className="running" aria-label="Running now">
      {busy.map(({ kind, b }) => {
        const s = b.stats, gone = Math.max(0, (now - b.ts) / 1000), part = kind === 'fuzz' ? Math.min(100, ((s?.seconds ?? 0) / (b.minutes * 60)) * 100) : null;
        return (
          <div key={`${kind}${b.id}`} className="run">
            <span className="adot working pulse" aria-hidden="true" />
            <div className="grow">
              <div><b>{kind === 'build' ? `Building ${b.source}` : `Fuzzing ${b.program.replace(/^live:/, 'the running server, ')}`}</b>{b.leadId ? <> for <a className="ref" onClick={() => onArea(b.leadId)}>area {b.leadId}</a></> : ''} <span className="muted mono">{kind === 'fuzz' ? `${clock(s?.seconds ?? 0)} of ${clock(b.minutes * 60)}` : clock(gone)}</span></div>
              {kind === 'fuzz' && <>
                <div className="rbar wide" role="progressbar" aria-valuenow={Math.round(part!)} aria-valuemin={0} aria-valuemax={100} aria-label="Time"><span style={{ width: `${part}%` }} /></div>
                <div className="muted small">{s && b.program?.startsWith('live:') ? <>{n(s.runs, 'session')} played, {n(s.reached, 'different answer')}, <b className={s.crashes ? 'warn-text' : ''}>{n(s.crashes, 'hit')}</b></> : s ? <>{n(s.runs, 'input')} tried, {s.perSecond.toLocaleString('en')} a second, {n(s.reached, 'place')} reached, <b className={s.crashes ? 'warn-text' : ''}>{n(s.crashes, 'crash', 'crashes')}</b></> : 'Starting, or waiting for a free place'}</div>
              </>}
            </div>
            <button className="btn small" onClick={() => stop(kind, b.id)}><Icon name="stop" size={13} />Stop</button>
          </div>
        );
      })}
      {failed && (
        <div className="run failed">
          <Icon name="s-review" size={15} />
          <div className="grow"><b>Build {failed.id} did not work.</b> <span className="muted">{failed.why}</span></div>
          <button className="btn small" onClick={() => setLog(log === failed.id ? null : failed.id)}>{log === failed.id ? 'Hide the log' : 'Show the log'}</button>
        </div>
      )}
      {log !== null && shown && <pre className="buildlog">{shown.log || 'The log is empty.'}</pre>}
    </div>
  );
}

/** The research on the code: what was picked, how far each part got, and what nobody has looked at. */
export function CodeView({ find, selected, onSelect, say, go }: { find: string; selected: number | null; onSelect: (id: number) => void; say: (text: string) => void; go: (n: Nav) => void }) {
  const [map] = useLive<{ areas: AreaRow[]; files: { total: number; left: number; notLookedAt: { source: string; file: string }[] } }>(() => act('research.map'), ['leads', 'findings', 'source']);
  const [files, setFiles] = useState(false);
  if (!map) return <div className="listwrap" />;
  const q = find.trim().toLowerCase(), seen = map.files.total - map.files.left;
  const RANK = { fuzzing: 0, working: 1, open: 2, 'not started': 3, closed: 4 };
  const shown = map.areas.filter((a) => !q || `${a.title} ${a.file} ${a.fn ?? ''}`.toLowerCase().includes(q)).sort((a, b) => Number(b.findings.length > 0) - Number(a.findings.length > 0) || RANK[a.state] - RANK[b.state] || a.id - b.id);
  return (
    <div className="listwrap">
      <Running onArea={onSelect} />
      {!map.areas.length ? (
        <div className="map-empty">
          <Icon name="code" size={22} />
          <b>No code areas yet</b>
          <span>An area is one part of the C or C++ code worth testing, such as a parser. The agent picks them, writes test programs for them and fuzzes them in a sealed container. You approve the first build.</span>
          <button className="btn primary" onClick={() => say('Research the C and C++ code for memory errors and other ways it can go wrong. Call research_guide first and follow it.')}>Ask the agent to start</button>
        </div>
      ) : (
        <div className="listcard">
          <table className="t" style={{ minWidth: 700 }}>
            <thead><tr><th style={{ width: '36%' }}>Area</th><th style={{ width: '19%' }}>State</th><th style={{ width: '16%' }}>Code reached</th><th style={{ width: '17%' }}>Work done</th><th>Findings</th></tr></thead>
            <tbody>
              {!shown.length && <tr><td colSpan={5} className="muted">Nothing matches.</td></tr>}
              {shown.map((a) => {
                const l = areaLook({ state: a.state, ...a.ran });
                return (
                  <tr key={a.id} className={`click${selected === a.id ? ' sel' : ''}`} onClick={() => onSelect(a.id)}>
                    <th scope="row"><a className="ref clamp2" title={a.title}>{a.title}</a><code className="where" title={`${a.file}${a.fn ? `: ${a.fn}` : ''}`}>{a.fn ? `${a.fn} \u00b7 ` : ''}{a.file}</code></th>
                    <td><span className="pill"><Icon name={l.icon} size={13} />{l.label}</span>{a.again.length > 0 && <div className="small warn-text" title={a.again.join('\n')}>Worth another look</div>}</td>
                    <td><Reach r={a.reached} /></td>
                    <td className="muted">{a.rounds ? n(a.rounds, 'round') : 'None'}{a.ran.minutes ? <><br />{a.ran.minutes < 1 ? 'Under a minute' : n(Math.round(a.ran.minutes), 'minute')} of fuzzing</> : ''}</td>
                    <td>{a.findings.length ? a.findings.slice(0, 3).map((f) => <div key={f.id}><a className="ref" title={f.title} onClick={(e) => { e.stopPropagation(); go({ tool: 'access', findingId: f.id }); }}>Finding {f.id}</a></div>) : <span className="muted">None</span>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {map.files.total > 0 && (
        <div className="codefiles">
          <button className="btn ghost small" aria-expanded={files} disabled={!map.files.left} onClick={() => setFiles(!files)}><Icon name={files ? 'down' : 'right'} size={13} />{seen} of {n(map.files.total, 'source file')} looked at</button>
          {files && <div className="filelist">{map.files.notLookedAt.map((f) => <code key={`${f.source}/${f.file}`}>{f.file}</code>)}{map.files.left > map.files.notLookedAt.length && <span className="muted">and {map.files.left - map.files.notLookedAt.length} more</span>}</div>}
        </div>
      )}
    </div>
  );
}

const Part = ({ label, children }: { label: string; children: ReactNode }) => <div className="rpart"><span className="muted">{label}</span><div>{children}</div></div>;

/** One area with every round on it, and the ways to go on: look again with a question, or set it aside. */
export function AreaDetail({ id, requests, onRequests, close, go, say, onSelect }: { id: number; requests: number; onRequests: () => void; close: () => void; go: (n: Nav) => void; say: (text: string) => void; onSelect: (id: number) => void }) {
  const [d] = useLive<any>(() => act('research.show', { id }), ['leads', 'findings', 'native'], [id]);
  const [mode, setMode] = useState<'' | 'dig' | 'close' | 'rename'>('');
  const [text, setText] = useState('');
  if (!d) return <div className="gdetail lead" />;
  const a: AreaRow = d.area, l = areaLook({ state: a.state, ...a.ran });
  const open = (m: typeof mode, was = '') => { setMode(mode === m ? '' : m); setText(was); };
  const busy = a.state === 'working' || a.state === 'fuzzing', rounds: any[] = [...d.rounds].reverse();
  const FORM = { dig: ['What should the next round find out?', 'Ask the agent'], close: ['Why set it aside? This is kept with the area.', 'Close area'], rename: ['New name', 'Save'] } as const;
  const submit = () => {
    const t = text.trim();
    if (!t || !mode) return;
    const done = () => { setMode(''); setText(''); };
    if (mode === 'dig') { say(`Look at code area ${id} ("${a.title}") again with research_dig. The question: ${t}`); done(); return; }
    (mode === 'close' ? act('leads.stop', { id, why: t }) : act('leads.update', { id, title: t })).then(done).catch(() => {});
  };
  return (
    <div className="gdetail lead">
      <div className="ld-head">
        <div className="ld-title">
          <div className="small muted">Code area {id} · <code>{a.fn ? `${a.fn} in ` : ''}{a.file}</code> · {isAgent(a.author) ? 'by the agent' : 'by you'}</div>
          <h2>{a.title}</h2>
          <div className="tagrow"><span className="pill"><Icon name={l.icon} size={13} />{l.label}</span>{a.tested && <span className={`chip ${GRADE[a.tested][0]}`} title={GRADE[a.tested][2]}>{GRADE[a.tested][1]}</span>}</div>
        </div>
        <div className="ld-tools">
          <IconButton icon="rename" label="Rename" on={mode === 'rename'} onClick={() => open('rename', a.title)} />
          {a.state !== 'closed' && <IconButton icon="stop" label="Close this area" on={mode === 'close'} onClick={() => open('close')} />}
          <span className="sep" />
          <IconButton icon="close" label="Close details" onClick={close} />
        </div>
      </div>
      <dl className="facts">
        <div><dt>Code reached</dt><dd><Reach r={a.reached} /></dd></div>
        <div><dt>Fuzzing</dt><dd>{a.ran.fuzzRuns ? `${n(a.ran.inputs, 'input')} in ${a.ran.minutes < 1 ? 'under a minute' : n(Math.round(a.ran.minutes), 'minute')}` : 'None'}</dd></div>
        <div><dt>Inputs tried by hand</dt><dd>{a.ran.replays || 'None'}</dd></div>
        <div><dt>Crashes</dt><dd>{a.ran.crashes || 'None'}</dd></div>
        {requests > 0 && <div><dt>Through the web app</dt><dd><a className="ref" onClick={onRequests}>{n(requests, 'request')}</a></dd></div>}
      </dl>
      {a.reach && <div className="sum"><b>How input gets here:</b> {a.reach}</div>}
      {d.note && <div className="sum">{d.note}</div>}
      {a.again.length > 0 && <div className="callout warnish"><Icon name="reopen" size={14} /><span><b>Worth another look:</b> {a.again.join('; ')}.</span></div>}
      {(d.from || d.branches.length > 0) && <div className="small muted">{d.from && <>Branched off <a className="ref" onClick={() => onSelect(d.from.id)}>area {d.from.id}</a>. </>}{d.branches.length > 0 && <>Led to {d.branches.map((b: any, i: number) => <span key={b.id}>{i ? ', ' : ''}<a className="ref" title={b.title} onClick={() => onSelect(b.id)}>area {b.id}</a></span>)}.</>}</div>}
      {mode && (
        <div className="inline-form" style={{ maxWidth: 640 }}>
          <input className="grow wideq" autoFocus value={text} maxLength={mode === 'rename' ? 120 : 500} aria-label={FORM[mode][0]} placeholder={FORM[mode][0]} onChange={(e) => setText(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') submit(); if (e.key === 'Escape') setMode(''); }} />
          <button className="btn primary" disabled={!text.trim()} onClick={submit}>{FORM[mode][1]}</button>
          <button className="btn ghost" onClick={() => setMode('')}>Cancel</button>
        </div>
      )}
      {a.findings.length > 0 && <div className="ld-list">{a.findings.map((f) => (
        <button key={f.id} className="frow" onClick={() => go({ tool: 'access', findingId: f.id })}><Verdict v={f.status} /><span className="chip id">Finding {f.id}</span><span className="grow">{f.title}</span><Icon name="right" size={14} /></button>
      ))}</div>}
      <div className="ld-bar">
        <h3>{rounds.length ? n(rounds.length, 'round') : 'No work on it yet'}</h3>
        {!rounds.length
          ? <button className="btn primary" onClick={() => say(`Start on code area ${id} ("${a.title}"): research_dig it with the question that matters most, get its briefing, and test it.`)}>Ask the agent to start</button>
          : <button className={mode === 'dig' ? 'btn on' : 'btn primary'} title={busy ? 'A round is going on. The agent gets your question next.' : undefined} onClick={() => open('dig', a.untried && a.untried.length < 200 && a.untried !== 'nothing' ? a.untried : '')}>Look here again</button>}
      </div>
      {rounds.length > 0 && <ol className="rounds">{rounds.map((r) => (
        <li key={r.id}>
          <div className="rhead"><span className="chip id">Round {r.n}</span><b>{r.question}</b><span className="mono muted" title={new Date(r.ts).toLocaleString()}>{time(r.ts).slice(0, 5)}</span></div>
          {r.ended === null && <Part label="State">Going on now</Part>}
          {r.learned && <Part label="Learned">{r.learned}</Part>}
          {r.untried && <Part label="Not tried">{r.untried}</Part>}
          {r.read.length > 0 && <Part label="Read"><span className="mono small">{r.read.join(', ')}</span></Part>}
          {r.fuzzing.map((f: any) => <Part key={f.id} label="Fuzzed"><code>{f.program}</code>{f.stats ? `: ${n(f.stats.runs, 'input')}, ${n(f.stats.reached, 'place')} reached. ` : ': '}{f.why}</Part>)}
          {r.crashes.map((c: any) => <Part key={c.id} label="Crash"><b>{String(c.type).replace(/-/g, ' ')}</b>{c.at ? <> at <code>{String(c.at.file).replace(/^\/src\//, '')}:{c.at.line}</code></> : ''}, {c.verdict === 'reproduced' ? 'same in every clean run' : 'not counted'}{c.findingId ? <> <RefChip kind="finding" label={`Finding ${c.findingId}`} onClick={() => go({ tool: 'access', findingId: c.findingId })} /></> : ''}</Part>)}
        </li>
      ))}</ol>}
    </div>
  );
}
