import { plain } from '../../../core/native/recipe';
import { useEffect, useState } from 'react';
import { act, app, hostOf, time, toast, useLive } from '../api';
import type { ViewProps } from '../App';
import { HttpText, RefChip, SEVERITIES, Severity, Status, Verdict, sevLabel, severityOf } from './shared';
import { Icon } from '../icons';

/** Saves a report of the given findings, or of every confirmed one, to a file the tester picks. */
export async function exportReport(ids: number[] | undefined, name: string) {
  const r = await act('findings.report', ids ? { ids } : {});
  const where = await app('report.save', r.markdown, name);
  if (where) toast(`Report saved to ${where}`);
}

const RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const KIND: Record<string, string> = { crash: 'Crash', stopped: 'App stopped', idor: 'Access control', stored: 'Stored input', exposure: 'Exposure', reflection: 'Reflected input', redirect: 'Open redirect', 'by-hand': 'Checked by hand', callback: 'Callback', leak: 'Data leak', 'prompt-leak': 'Prompt leak' };
/** The title without the request it was found on: the page shows that on its own line. */
const headingOf = (f: any) => String(f.title).replace(/: [A-Z]+ \S+$/, '') || f.title;
const statusOf = (f: any) => (f.kind === 'by-hand' ? 'byhand' : f.status);

/** Every finding in the project, most severe first. */
export function FindingsView({ nav, go }: ViewProps) {
  const [findings] = useLive<any[]>(() => act('findings.list'), ['findings']);
  const [open, setOpen] = useState<number | null>(nav.findingId ?? null);
  const [filter, setFilter] = useState<'all' | 'confirmed' | 'needs_review'>('all');
  useEffect(() => { setOpen(nav.findingId ?? null); }, [nav]);
  if (open) return <FindingView id={open} back={() => setOpen(null)} go={go} />;

  const all = findings ?? [];
  const shown = all.filter((f) => filter === 'all' || f.status === filter).sort((a, b) => RANK[severityOf(a)] - RANK[severityOf(b)] || b.id - a.id);
  const count = { all: all.length, confirmed: all.filter((f) => f.status === 'confirmed').length, needs_review: all.filter((f) => f.status === 'needs_review').length };
  return (
    <div className="page">
      <header className="page-head">
        <div>
          <h1>Findings</h1>
          <p className="muted">Confirmed means a fixed rule proved it, or you checked it yourself. Everything else still needs your eyes.</p>
        </div>
        {count.confirmed > 0 && <button className="btn" onClick={() => { void exportReport(undefined, 'security-report'); }}><Icon name="export" size={14} />Export report</button>}
      </header>
      <div className="filters" role="group" aria-label="Filter">
        {([['all', 'All'], ['confirmed', 'Confirmed'], ['needs_review', 'Needs review']] as const).map(([k, label]) => (
          <button key={k} className={filter === k ? 'fpill on' : 'fpill'} aria-pressed={filter === k} onClick={() => setFilter(k)}>{label}<span className="n">{count[k]}</span></button>
        ))}
      </div>
      {!shown.length ? (
        <div className="blank">
          <Icon name="findings" size={22} />
          <b>{all.length ? 'Nothing matches this filter' : 'No findings yet'}</b>
          <span>{all.length ? 'Try another filter.' : 'A finding appears here when a proof rule passes, or when you confirm a lead yourself.'}</span>
          {!all.length && <button className="btn" onClick={() => go({ tool: 'agent' })}>Open Research</button>}
        </div>
      ) : (
        <div className="table-wrap">
          <table className="grid">
            <thead><tr><th style={{ width: 96 }}>Severity</th><th style={{ width: 150 }}>Status</th><th style={{ width: 56 }}>#</th><th>Finding</th><th style={{ width: 150 }}>Kind</th><th style={{ width: 90 }}>Found</th></tr></thead>
            <tbody>
              {shown.map((f) => (
                <tr key={f.id} className="click" onClick={() => setOpen(f.id)}>
                  <td><Severity s={severityOf(f)} /></td>
                  <td><Verdict v={statusOf(f)} /></td>
                  <td className="mono muted">{f.id}</td>
                  <td className="wrap"><b className="ftitle clamp2" title={f.title}>{f.title}</b></td>
                  <td className="muted">{KIND[f.kind] ?? f.kind}</td>
                  <td className="mono muted">{time(f.ts).slice(0, 5)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/** Only the tester gets past "needs review", and only after checking the two things a replay cannot show. */
function CrashReview({ id, back }: { id: number; back: () => void }) {
  const [reaches, setReaches] = useState(false);
  const [correct, setCorrect] = useState(false);
  const [note, setNote] = useState('');
  const decide = (p: object, then?: () => void) => act('native.review', { findingId: id, ...p }).then(then).catch((e) => toast(String(e.message ?? e)));
  return (
    <section className="fcard crash-review">
      <h3>Your review</h3>
      <label><input type="checkbox" checked={reaches} onChange={(e) => setReaches(e.target.checked)} />Real outside input can reach this code</label>
      <label><input type="checkbox" checked={correct} onChange={(e) => setCorrect(e.target.checked)} />The test uses the code the way it is meant to be used</label>
      <textarea rows={2} aria-label="Note" value={note} maxLength={4000} onChange={(e) => setNote(e.target.value)} placeholder="How you know. Needed to reject it." />
      <div className="btns">
        <button className="btn primary" disabled={!reaches || !correct} onClick={() => decide({ decision: 'confirm', inputReachesIt: true, programIsCorrect: true, note })}>Confirm</button>
        <button className="btn" disabled={!note.trim()} onClick={() => decide({ decision: 'reject', note }, back)}>Reject</button>
      </div>
    </section>
  );
}

/** A file kept with a script, as text when it is one. */
function fileText(base64: string): string {
  const text = new TextDecoder().decode(Uint8Array.from(atob(base64), (c) => c.charCodeAt(0)));
  return /[\0\ufffd]/.test(text.slice(0, 4000)) ? `Not text, ${atob(base64).length.toLocaleString('en')} bytes` : plain(text);
}

/** What crashed it and in what, with a way to get the input out. */
function CrashFacts({ id }: { id: number }) {
  const [c] = useLive<any>(() => act('native.crashes', { id }), ['findings'], [id]);
  if (!c) return null;
  const save = () => app('crash.save', id).then((where) => { if (where) toast(`Saved to ${where}`); }).catch((e) => toast(String(e.message ?? e)));
  return (
    <section className="fcard">
      <h3>How to see it again</h3>
      <dl className="facts">
        <div><dt>Test program</dt><dd><code>{c.program}</code> of build {c.buildId}</dd></div>
        <div><dt>Input</dt><dd>{c.inputLength.toLocaleString('en')} byte{c.inputLength === 1 ? '' : 's'}</dd></div>
        <div><dt>Clean runs</dt><dd>{c.runs}</dd></div>
        {c.at && <div><dt>Place</dt><dd><code>{String(c.at.file).replace(/^\/src\//, '')}:{c.at.line}</code></dd></div>}
      </dl>
      <div className="btns"><button className="btn" onClick={save}><Icon name="export" size={14} />Save the input</button></div>
    </section>
  );
}

type Tab = 'overview' | 'evidence' | 'raw' | 'notes';

export function FindingView({ id, back, go }: { id: number; back: () => void; go: ViewProps['go'] }) {
  const [f] = useLive<any>(() => act('findings.get', { id }), ['findings'], [id]);
  const [busy, setBusy] = useState(false);
  const [tab, setTab] = useState<Tab>('overview');
  const [which, setWhich] = useState(0);
  const [noting, setNoting] = useState(false);
  if (!f) return <div className="empty">Loading...</div>;

  const retests: any[] = f.evidence.retests ?? [];
  const last = retests[retests.length - 1];
  const severity = severityOf(f);
  const notes: string = f.evidence.notes ?? '';
  const requests: any[] = f.requests ?? [];
  const labels: string[] = f.evidence.labels ?? [`As ${f.evidence.owner} (owner)`, `As ${f.evidence.other}`, 'Signed out'];
  const first = requests[0];
  const retest = () => { setBusy(true); act('findings.retest', { id }).then((r) => toast(`Retest: ${r.result}. ${r.why}`)).catch((e) => toast(String(e.message ?? e))).finally(() => setBusy(false)); };
  const copyCurl = (requestId: number) => act('findings.curl', { requestId }).then((r) => navigator.clipboard.writeText(r.curl)).then(() => toast('Copied as a curl command. It holds the real session, so mind where you paste it.')).catch(() => toast('Could not copy.'));
  const saveNotes = (text: string) => { if (text !== notes) act('findings.annotate', { id, notes: text }).catch(() => {}); };
  const tabs: [Tab, string, number?][] = [['overview', 'Overview'], ['evidence', 'Evidence', requests.length], ...(f.kind === 'crash' || f.kind === 'shown' ? [] : [['raw', 'Raw traffic'] as [Tab, string]]), ['notes', 'Notes', notes ? 1 : undefined]];
  const colHead = (r: any, i: number) => (
    <div className="ev-head">
      <span className="ev-who" title={labels[i]}>{labels[i] ?? `Request ${r.id}`}</span>
      <Status code={r.status} error={r.error} />
      <span className="grow" />
      <button className="btn ghost small" title="Copy this request as a curl command. It holds the real session." onClick={() => copyCurl(r.id)}><Icon name="copy" size={13} />curl</button>
      <RefChip kind="request" label={`Request ${r.id}`} onClick={() => go({ tool: 'traffic', requestId: r.id })} />
    </div>
  );

  return (
    <div className="page finding">
      <header className="fhead">
        <nav className="crumbs" aria-label="Breadcrumb">
          <a onClick={() => go({ tool: 'agent' })}>Research</a><span>/</span><a onClick={back}>Findings</a><span>/</span><b>#{id}</b>
        </nav>
        <div className="fhead-row">
          <div className="fhead-main">
            <h1 title={f.title}>{first ? headingOf(f) : f.title}</h1>
            <div className="fbadges">
              <label className={`sevb sevsel sev-${severity}`} title={f.evidence.severity ? 'Severity, as you set it' : 'Suggested from the kind of finding. Change it if you see it differently.'}>
                <span className="sr">Severity</span>
                <select value={severity} onChange={(e) => act('findings.annotate', { id, severity: e.target.value }).catch(() => {})}>{SEVERITIES.map((s) => <option key={s} value={s}>{sevLabel(s)}</option>)}</select>
                <Icon name="down" size={12} />
              </label>
              <Verdict v={statusOf(f)} />
              <span className="chip id">#{id}</span>
              {f.leadId && <RefChip kind="lead" label={`Lead ${f.leadId}`} onClick={() => go({ tool: 'agent', leadId: f.leadId })} />}
            </div>
            {first && <div className="fendpoint"><span className="method">{first.method}</span><code title={first.path}>{first.path}</code>{first.host && <span className="muted ellipsis" title={hostOf(first)}>{hostOf(first)}</span>}</div>}
          </div>
          <div className="fhead-actions">
            {f.kind !== 'by-hand' && f.kind !== 'crash' && f.kind !== 'shown' && f.kind !== 'stopped' && <button className="btn" disabled={busy} onClick={retest} title="Send the same requests again and check whether the proof is still there, for example after a fix"><Icon name="retest" size={14} className={busy ? 'spin' : ''} />{busy ? 'Retesting' : 'Retest'}</button>}
            <button className="btn" onClick={() => exportReport([id], f.title)}><Icon name="export" size={14} />Export</button>
          </div>
        </div>
        <div className="tabs2" role="tablist">
          {tabs.map(([k, label, n]) => <button key={k} role="tab" aria-selected={tab === k} className={tab === k ? 'on' : ''} onClick={() => setTab(k)}>{label}{n ? <span className="n">{n}</span> : null}</button>)}
        </div>
      </header>

      {tab === 'overview' && (
        <div className="fbody narrow">
          <section className="fcard">
            <h3>Proof</h3>
            <p className="proof-text">{f.proof}</p>
            {f.status === 'needs_review' && f.kind !== 'crash' && f.kind !== 'shown' && <p className="callout"><Icon name="s-review" size={14} />Not confirmed: no fixed rule proved the data belongs to the owner. Check the responses yourself.</p>}
            {last && <p className={`callout ${last.result === 'fixed' ? 'good' : last.result === 'still there' ? 'bad' : ''}`}><Icon name="retest" size={14} /><span><b>Retested {time(last.ts)}: {last.result}.</b> {last.why}</span></p>}
          </section>
          {f.evidence.changedCopy && <p className="callout"><Icon name="s-review" size={14} />Only seen in {f.evidence.changedCopy}, which the build changed. The change could be the cause.</p>}
          {f.evidence.sameCause?.length > 0 && (
            <section className="fcard">
              <h3>Also covers, according to the agent</h3>
              {f.evidence.sameCause.map((s: any) => <div key={s.crashId} className="same"><p><b>{s.title}</b> (crash {s.crashId}). {s.why} <span className="muted">{s.checked}</span></p><button className="btn small" title="Make it a finding of its own again" onClick={() => act('native.split', { crashId: s.crashId }).then((r) => toast(`It is finding ${r.findingId} now.`)).catch(() => {})}>Take out</button></div>)}
            </section>
          )}
          {f.kind === 'crash' && f.evidence.crashId && <CrashFacts id={f.evidence.crashId} />}
          {f.kind === 'shown' && <section className="fcard"><h3>The script that shows it</h3><pre className="crash-trace">{plain(f.evidence.script)}</pre>{f.evidence.files?.map((x: any) => <details key={x.name}><summary>{x.name}</summary><pre className="crash-trace">{fileText(x.base64)}</pre></details>)}<p className="muted">Run on build {f.evidence.buildId}</p></section>}
          {(f.kind === 'crash' || f.kind === 'shown') && f.status === 'needs_review' && <CrashReview id={id} back={back} />}
          {f.agentOpinion && (
            <section className="fcard opinion">
              <h3><Icon name="agent" size={13} />Agent opinion, not proof</h3>
              <p>{f.agentOpinion}</p>
            </section>
          )}
          {requests.length > 0 && (
            <section className="fcard">
              <h3>What was compared</h3>
              <div className="cmp">
                {requests.map((r, i) => (
                  <button key={r.id} className="cmp-row" onClick={() => { setWhich(i); setTab('evidence'); }}>
                    <span className="cmp-who" title={labels[i]}>{labels[i] ?? `Request ${r.id}`}</span>
                    <Status code={r.status} error={r.error} />
                    <code className="grow ellipsis" title={`${r.method} ${r.path}`}>{r.method} {r.path}</code>
                    <span className="mono muted">req {r.id}</span>
                    <Icon name="right" size={14} />
                  </button>
                ))}
              </div>
            </section>
          )}
          <section className="fcard">
            <h3>Notes</h3>
            {noting || notes
              ? <NoteEditor key={id} notes={notes} save={saveNotes} autoFocus={noting} rows={3} />
              : <button className="btn ghost add-note" onClick={() => setNoting(true)}><Icon name="plus" size={14} />Add note</button>}
          </section>
        </div>
      )}

      {tab === 'evidence' && (
        requests.length ? (
          <div className="ev-cols" style={{ gridTemplateColumns: `repeat(${requests.length}, minmax(300px, 1fr))` }}>
            {requests.map((r, i) => (
              <section key={r.id} className={`ev-col${which === i ? ' lit' : ''}`}>
                {colHead(r, i)}
                <div className="ev-scroll">
                  <HttpText text={r.request} fold title="Request" />
                  <HttpText text={r.response} fold marks={f.evidence.markersFound} title="Response" empty={r.error ?? 'No response'} />
                </div>
              </section>
            ))}
          </div>
        ) : f.kind === 'crash' ? <div className="ev-scroll"><pre className="crash-trace">{plain(f.evidence.trace ?? '')}</pre></div>
          : f.kind === 'shown' ? <div className="ev-scroll"><pre className="crash-trace">{`With the attack:\n${plain(f.evidence.trace)}\n\nWithout it:\n${plain(f.evidence.control)}`}</pre></div>
          : <div className="blank"><Icon name="s-confirmed" size={22} /><b>Checked by hand</b><span>You confirmed this yourself, so there is no recorded comparison. The requests are on the lead.</span></div>
      )}

      {tab === 'raw' && (
        requests.length ? (
          <div className="raw">
            <div className="segmented" role="group" aria-label="Which request">
              {requests.map((r, i) => <button key={r.id} className={which === i ? 'on' : ''} aria-pressed={which === i} title={labels[i]} onClick={() => setWhich(i)}>{labels[i] ?? `Request ${r.id}`}</button>)}
            </div>
            {(() => { const r = requests[Math.min(which, requests.length - 1)]; return (
              <div className="raw-cols" key={r.id}>
                <section className="ev-col"><div className="ev-scroll"><HttpText text={r.request} raw title="Request" /></div></section>
                <section className="ev-col"><div className="ev-scroll"><HttpText text={r.response} raw marks={f.evidence.markersFound} title="Response" empty={r.error ?? 'No response'} /></div></section>
              </div>
            ); })()}
          </div>
        ) : <div className="blank"><b>No recorded traffic</b><span>This finding was confirmed by hand.</span></div>
      )}

      {tab === 'notes' && (
        <div className="fbody narrow">
          <section className="fcard">
            <h3>Your notes</h3>
            <NoteEditor key={id} notes={notes} save={saveNotes} rows={8} />
            <p className="muted small">Saved when you click away. Notes go in the exported report.</p>
          </section>
          {retests.length > 0 && (
            <section className="fcard">
              <h3>Retests</h3>
              {[...retests].reverse().map((r, i) => <p key={i} className={`callout ${r.result === 'fixed' ? 'good' : r.result === 'still there' ? 'bad' : ''}`}><Icon name="retest" size={14} /><span><b>{time(r.ts)}: {r.result}.</b> {r.why}</span></p>)}
            </section>
          )}
        </div>
      )}
    </div>
  );
}

function NoteEditor({ notes, save, rows, autoFocus }: { notes: string; save: (t: string) => void; rows: number; autoFocus?: boolean }) {
  const [text, setText] = useState(notes);
  return <textarea className="notes" rows={rows} autoFocus={autoFocus} value={text} placeholder="Impact, who to tell, how to fix. Notes go in the report." onChange={(e) => setText(e.target.value)} onBlur={() => save(text)} />;
}
