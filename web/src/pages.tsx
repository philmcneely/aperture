/**
 * Additional dashboard pages — wiring the existing, tested API surface
 * into the SPA: sessions/actions browser, governance (reviews, decoys),
 * billing (spend + reconciliation), exports. Pure frontend; no new
 * backend endpoints.
 */
import { useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import { api, getToken } from './api.js';
import { findingCitations } from './findingEvidence.js';
import type { SessionRow, ReviewRow, DecoyRow, SpendRow, ReconRow, BrowseFilters, IndicatorFilters, IndicatorPivot, CaseRow, CaseDetail, CaseEvent, CaseSessionTree, RuleBundleMeta, RulePreview, RuleDryRunResult, RuleDryRunMatch, CoverageSurface } from './api.js';
import { useData, useCursorPages } from './hooks.js';
import { Loading, EmptyState, ErrorState } from './states.js';
import { caseLineage, previewCrossAgent, previewLimit } from './caseLineage.js';

function downloadUrl(url: string): void {
  // Export endpoints are bearer-gated; fetch with the token and save.
  void fetch(url, { headers: { Authorization: `Bearer ${getToken()}` } })
    .then((r) => r.blob())
    .then((b) => {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(b);
      a.download = url.split('/').pop()?.split('?')[0] ?? 'export';
      a.click();
      URL.revokeObjectURL(a.href);
    });
}

export function ExportButton({ dataset }: { dataset: string }): ReactNode {
  return (
    <span style={{ marginLeft: '1rem' }}>
      <button onClick={() => downloadUrl(api.exportUrl(dataset, 'csv'))}>⤓ csv</button>{' '}
      <button onClick={() => downloadUrl(api.exportUrl(dataset, 'json'))}>⤓ json</button>
    </span>
  );
}

function FilterForm({ value, onChange, onApply, onReset }: {
  value: BrowseFilters;
  onChange: (next: BrowseFilters) => void;
  onApply: () => void;
  onReset: () => void;
}): ReactNode {
  const field = (key: keyof BrowseFilters, label: string, type = 'text', placeholder = ''): ReactNode => (
    <label style={{ display: 'flex', flexDirection: 'column', gap: '.2rem' }}>
      <span className="muted">{label}</span>
      <input
        type={type}
        value={value[key] ?? ''}
        placeholder={placeholder}
        onChange={(e) => onChange({ ...value, [key]: e.target.value })}
        style={{ background: 'var(--bg)', color: 'var(--text)', border: '1px solid var(--border)', padding: '.35rem' }}
      />
    </label>
  );
  return (
    <form
      style={{ display: 'flex', gap: '.8rem', alignItems: 'flex-end', flexWrap: 'wrap', margin: '.8rem 0' }}
      onSubmit={(e) => { e.preventDefault(); onApply(); }}
    >
      {field('machine', 'machine', 'text', 'm_…')}
      {field('tool', 'tool', 'text', 'claude-code')}
      {field('user', 'user email', 'email', 'owner@…')}
      {field('from', 'from (UTC)', 'date')}
      {field('to', 'to (UTC)', 'date')}
      <button type="submit">apply filters</button>
      <button type="button" onClick={onReset}>clear</button>
    </form>
  );
}

export function Sessions(): ReactNode {
  const [draft, setDraft] = useState<BrowseFilters>({});
  const [filters, setFilters] = useState<BrowseFilters>({});
  const list = useCursorPages(
    (cursor) => api.sessions(200, cursor, filters).then((page) => ({ items: page.sessions, nextCursor: page.nextCursor })),
    [filters.machine, filters.tool, filters.user, filters.from, filters.to],
  );
  const [selected, setSelected] = useState<SessionRow | undefined>(undefined);
  const timeline = useCursorPages(
    (cursor) => (selected
      ? api.actions(undefined, 200, cursor, selected.id).then((page) => ({ items: page.actions, nextCursor: page.nextCursor }))
      : Promise.resolve({ items: [], nextCursor: undefined })),
    [selected?.id],
  );
  if (selected) {
    const mine = timeline.items;
    return (
      <>
        <h1><button type="button" className="link-button" onClick={() => setSelected(undefined)}>sessions</button> / {selected.externalSessionId}</h1>
        <p className="muted">{selected.toolSlug} · {selected.agentId} · {selected.userEmail} · {selected.hostname}</p>
        <h2>Action timeline ({mine.length})</h2>
        {timeline.error && <ErrorState message={timeline.error} onRetry={timeline.reload} />}
        {timeline.loading && mine.length === 0 && <Loading label="Loading action timeline…" />}
        {!timeline.loading && !timeline.error && mine.length === 0 && <EmptyState>No actions recorded for this session yet.</EmptyState>}
        <table>
          <thead><tr><th>ts</th><th>tool</th><th>class</th><th>input</th><th>signals</th></tr></thead>
          <tbody>
            {mine.map((a) => (
              <tr key={a.id}>
                <td>{a.ts}</td><td>{a.toolName}</td>
                <td className={a.toolClass === 'dangerous' || a.toolClass === 'destructive' ? 'sev-high' : 'muted'}>{a.toolClass}</td>
                <td>{(a.input ?? '').slice(0, 100)}</td>
                <td>{(a.riskSignals ?? []).map((s) => <span className="pill" key={s}>{s}</span>)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      {timeline.error && <div className="error">{timeline.error}</div>}
      {timeline.loading && <p className="muted">Loading…</p>}
      {timeline.hasMore && <button onClick={timeline.loadMore}>Load more timeline actions</button>}
      </>
    );
  }
  return (
    <>
      <h1>Sessions <ExportButton dataset="sessions" /></h1>
      <FilterForm
        value={draft}
        onChange={setDraft}
        onApply={() => setFilters(draft)}
        onReset={() => { setDraft({}); setFilters({}); }}
      />
      {list.error && <ErrorState message={list.error} onRetry={list.reload} />}
      {list.loading && list.items.length === 0 && <Loading label="Loading sessions…" />}
      {!list.loading && !list.error && list.items.length === 0 && (
        <EmptyState>No sessions yet. Point a sensor at this server and push, or run <code>./scripts/quickstart.sh</code> to seed the demo fleet.</EmptyState>
      )}
      <table>
        <thead><tr><th>started</th><th>tool</th><th>agent</th><th>user</th><th>machine</th></tr></thead>
        <tbody>
          {list.items.map((s) => (
            <tr key={s.id}>
              <td>{s.startedAt}</td>
              <td><button type="button" className="link-button" onClick={() => setSelected(s)}>{s.toolSlug}</button></td>
              <td>{s.agentId}</td><td>{s.userEmail}</td><td>{s.hostname}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {list.error && <div className="error">{list.error}</div>}
      {list.loading && <p className="muted">Loading…</p>}
      {list.hasMore && <button onClick={list.loadMore}>Load more sessions</button>}
    </>
  );
}

export function Actions(): ReactNode {
  const [cls, setCls] = useState<string>('');
  const [draft, setDraft] = useState<BrowseFilters>({});
  const [filters, setFilters] = useState<BrowseFilters>({});
  const list = useCursorPages(
    (cursor) => api.actions(cls || undefined, 200, cursor, undefined, filters)
      .then((page) => ({ items: page.actions, nextCursor: page.nextCursor })),
    [cls, filters.machine, filters.tool, filters.user, filters.from, filters.to],
  );
  const classes = ['', 'read', 'write', 'destructive', 'sensitive', 'dangerous'];
  return (
    <>
      <h1>Actions <ExportButton dataset="actions" /></h1>
      <p>
        {classes.map((c) => (
          <button key={c} onClick={() => setCls(c)} style={cls === c ? { borderColor: 'var(--accent)' } : {}}>
            {c || 'all'}
          </button>
        ))}
      </p>
      <FilterForm
        value={draft}
        onChange={setDraft}
        onApply={() => setFilters(draft)}
        onReset={() => { setDraft({}); setFilters({}); }}
      />
      {list.error && <ErrorState message={list.error} onRetry={list.reload} />}
      {list.loading && list.items.length === 0 && <Loading label="Loading actions…" />}
      {!list.loading && !list.error && list.items.length === 0 && <EmptyState>No actions match this view yet.</EmptyState>}
      <table>
        <thead><tr><th>ts</th><th>tool</th><th>class</th><th>input</th><th>agent</th><th>signals</th></tr></thead>
        <tbody>
          {list.items.map((a) => (
            <tr key={a.id}>
              <td>{a.ts}</td><td>{a.toolName}</td>
              <td className={a.toolClass === 'dangerous' || a.toolClass === 'destructive' ? 'sev-high' : 'muted'}>{a.toolClass}</td>
              <td>{(a.input ?? '').slice(0, 90)}</td><td>{a.agentId}</td>
              <td>{(a.riskSignals ?? []).map((s) => <span className="pill" key={s}>{s}</span>)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {list.error && <div className="error">{list.error}</div>}
      {list.loading && <p className="muted">Loading…</p>}
      {list.hasMore && <button onClick={list.loadMore}>Load more actions</button>}
    </>
  );
}

function pivotLabel(p: IndicatorPivot): string {
  const event = p.eventId ? p.eventId.slice(0, 16) : '';
  const session = p.sessionId ? p.sessionId.slice(0, 16) : '';
  const agent = p.agentId ?? p.subAgentId ?? '';
  return [event, session, agent].filter(Boolean).join(' · ') || p.machineId || '—';
}

export function Indicators(): ReactNode {
  const [draft, setDraft] = useState<IndicatorFilters>({});
  const [filters, setFilters] = useState<IndicatorFilters>({});
  const list = useCursorPages(
    (cursor) => api.indicators(200, cursor, filters)
      .then((page) => ({ items: page.indicators, nextCursor: page.nextCursor })),
    [filters.type, filters.machine, filters.value, filters.session, filters.agent],
  );
  const field = (key: keyof IndicatorFilters, label: string, placeholder = ''): ReactNode => (
    <label style={{ display: 'flex', flexDirection: 'column', gap: '.2rem' }}>
      <span className="muted">{label}</span>
      <input
        value={draft[key] ?? ''}
        placeholder={placeholder}
        onChange={(e) => setDraft({ ...draft, [key]: e.target.value })}
        style={{ background: 'var(--bg)', color: 'var(--text)', border: '1px solid var(--border)', padding: '.35rem' }}
      />
    </label>
  );
  return (
    <>
      <h1>Indicators <ExportButton dataset="indicators" /></h1>
      <p className="muted">Derived observables from redacted action events — normalized/defanged, URL credentials/query stripped, loopback/private noise suppressed, sample pivots bounded.</p>
      <form
        style={{ display: 'flex', gap: '.8rem', alignItems: 'flex-end', flexWrap: 'wrap', margin: '.8rem 0' }}
        onSubmit={(e) => { e.preventDefault(); setFilters(draft); }}
      >
        <label style={{ display: 'flex', flexDirection: 'column', gap: '.2rem' }}>
          <span className="muted">type</span>
          <select
            value={draft.type ?? ''}
            onChange={(e) => setDraft({ ...draft, type: e.target.value })}
            style={{ background: 'var(--bg)', color: 'var(--text)', border: '1px solid var(--border)', padding: '.35rem' }}
          >
            <option value="">all</option>
            {['domain', 'url', 'ipv4', 'ipv6', 'email', 'hash'].map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
        </label>
        {field('value', 'value contains', 'example[.]com')}
        {field('machine', 'machine', 'm_…')}
        {field('session', 'session pivot', 'sess_…')}
        {field('agent', 'agent pivot', 'claude-code:default')}
        <button type="submit">apply filters</button>
        <button type="button" onClick={() => { setDraft({}); setFilters({}); }}>clear</button>
      </form>
      {list.error && <ErrorState message={list.error} onRetry={list.reload} />}
      {list.loading && list.items.length === 0 && <Loading label="Loading indicators…" />}
      {!list.loading && !list.error && list.items.length === 0 && (
        <EmptyState>No indicators match this view yet. Push action telemetry or run an OTLP collector.</EmptyState>
      )}
      <table>
        <thead><tr><th>type</th><th>value</th><th>count</th><th>first seen</th><th>last seen</th><th>machine / owner</th><th>sample pivots</th></tr></thead>
        <tbody>
          {list.items.map((row) => (
            <tr key={row.id}>
              <td><span className="pill">{row.type}</span></td>
              <td><code>{row.value}</code></td>
              <td>{row.count}</td>
              <td>{row.firstSeenAt}</td>
              <td>{row.lastSeenAt}</td>
              <td>{row.machineId} · {row.ownerEmail}</td>
              <td>
                {(row.samplePivots ?? []).map((p, i) => (
                  <span className="pill" key={`${p.eventId ?? ''}-${i}`} title={[p.eventId, p.sessionId, p.agentId, p.subAgentId].filter(Boolean).join(' / ')}>
                    {pivotLabel(p)}
                  </span>
                ))}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {list.hasMore && <button onClick={list.loadMore}>Load more indicators</button>}
    </>
  );
}

function caseEventTone(eventType: string | null): string {
  if (!eventType) return '';
  if (eventType === 'permission.denied') return 'sev-high';
  if (eventType.endsWith('.result')) return 'muted';
  if (eventType.startsWith('permission.')) return 'sev-warn';
  return '';
}

function CrossAgentPreview({ id, tree }: { id: string; tree: CaseSessionTree[] }): ReactNode {
  const [minutes, setMinutes] = useState(5);
  const sample = useData(() => api.caseEvents(id, previewLimit), [id]);
  if (sample.error) return <ErrorState message={sample.error} onRetry={sample.reload} />;
  if (!sample.data) return <Loading label="Loading case events for preview…" />;
  const { events, nextCursor } = sample.data;
  const matches = previewCrossAgent(tree, events, minutes);
  const reference = (e: CaseEvent) => (
    <td style={{ overflowWrap: 'anywhere' }}>
      <div>{e.agentId}{e.subAgentId ? ` · ${e.subAgentId}` : ''}</div>
      <code>{e.sessionId}</code><br /><code>{e.id}</code>
    </td>
  );
  return (
    <section aria-label="Cross-agent preview">
      <h2>Cross-agent preview · observe only</h2>
      <p>Look for an untrusted-content signal followed by a write-class action from a different agent or subagent
        in a direct child session. Review the events to assess any connection. The preview saves no findings and triggers no actions.</p>
      <label>Time window{' '}
        <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
          {[1, 5, 10, 30].map((n) => <option key={n} value={n}>{n} min</option>)}
        </select>
      </label>
      <p role="status">{matches.length} {matches.length === 1 ? 'match' : 'matches'} within {minutes} min across {Math.min(events.length, previewLimit)} events.</p>
      {(nextCursor || events.length > previewLimit) &&
        <p className="sev-warn">Incomplete coverage. Earlier events may be outside the sample.</p>}
      {matches.length === 0 ? <EmptyState>No matches in the sampled events.</EmptyState> : (
        <table>
          <thead><tr><th>Parent signal</th><th>Child write-class action</th><th>Elapsed</th><th>Observed outcome</th></tr></thead>
          <tbody>{matches.map(({ parent, child, elapsedMs, outcome, outcomeId }) => (
            <tr key={child.id}>
              {reference(parent)}{reference(child)}
              <td>{elapsedMs / 1000} s</td>
              <td style={{ overflowWrap: 'anywhere' }}>
                {outcome}
                {outcomeId && outcomeId !== child.id && <div><code>{outcomeId}</code></div>}
              </td>
            </tr>
          ))}</tbody>
        </table>
      )}
    </section>
  );
}

function CaseInvestigation({ id, onBack }: { id: string; onBack: () => void }): ReactNode {
  const [preview, setPreview] = useState(false);
  const detail = useData(() => api.caseDetail(id), [id]);
  const [pinned, setPinned] = useState<CaseEvent>();
  const [notice, setNotice] = useState('');
  const [lookingUp, setLookingUp] = useState(false);
  useEffect(() => {
    if (pinned) document.getElementById(`case-event-${pinned.id}`)?.focus();
  }, [pinned]);
  const events = useCursorPages(
    (cursor) => api.caseEvents(id, 200, cursor)
      .then((page) => ({ items: page.events, nextCursor: page.nextCursor })),
    [id],
  );
  if (detail.loading && !detail.data) return <><button onClick={onBack}>cases</button><Loading label="Loading case investigation…" /></>;
  if (detail.error) return <><button onClick={onBack}>cases</button><ErrorState message={detail.error} onRetry={detail.reload} /></>;
  const d = detail.data as CaseDetail;
  const tree = d.sessionTree;
  const { lookup, parentOf, children, issue } = caseLineage(tree);
  const extra = pinned && !events.items.some((e) => e.id === pinned.id) ? pinned : undefined;
  const timeline = extra ? [extra, ...events.items] : events.items;
  const byId = new Map(timeline.map((e) => [e.id, e]));
  const openEvent = async (session: CaseSessionTree, eventId: string) => {
    if (lookingUp) return;
    setNotice('');
    const loaded = byId.get(eventId);
    try {
      if (!loaded) setLookingUp(true);
      const event = loaded ?? (await api.caseEvents(id, 1, undefined, session.sessionId, eventId)).events[0];
      if (!event || event.id !== eventId || lookup(event.sessionId, event) !== session) {
        setNotice('Cited event unavailable.');
      } else if (loaded) {
        document.getElementById(`case-event-${eventId}`)?.focus();
      } else {
        setPinned(event);
      }
    } catch {
      setNotice('Could not load the cited event. Try again.');
    } finally {
      setLookingUp(false);
    }
  };
  const citations = (finding: CaseDetail['findings'][number]) => {
    const refs = findingCitations(finding);
    if (!refs.length) return '—';
    const sessionId = finding.evidence?.sessionId;
    const session = typeof sessionId === 'string' && finding.ownerEmail && finding.machineId &&
      lookup(sessionId, { userEmail: finding.ownerEmail, machineId: finding.machineId });
    if (!session) return 'Unavailable';
    return refs.map(({ id: eventId, label }) => (
      <div key={label}>
        <button type="button" className="link-button" aria-disabled={lookingUp}
          onClick={() => void openEvent(session, eventId)}>{label}</button>
      </div>
    ));
  };
  const sessionLink = (s: CaseSessionTree) => <a href={`#case-${s.sessionId}`}>{s.externalSessionId}</a>;
  const eventSession = (event: CaseEvent) => {
    const s = lookup(event.sessionId, event);
    if (!s) return <span className="muted">Session unavailable · {event.sessionId}</span>;
    const problem = issue(s);
    const parent = parentOf(s);
    return <>
      {sessionLink(s)}
      {problem ? <div className="sev-warn">{problem}</div> : parent && <div>Parent {sessionLink(parent)}</div>}
    </>;
  };
  const renderTree = (node: CaseSessionTree, depth: number): ReactNode[] => {
    const descendants = children.get(node) ?? [];
    const problem = issue(node);
    const row = (
      <tr key={node.sessionId} id={`case-${node.sessionId}`} tabIndex={-1}>
        <td style={{ paddingLeft: `${Math.min(depth, 8) * 1.2}rem` }}>
          {depth > 0 ? '↳ ' : ''}{node.externalSessionId}
          {problem && <div className="sev-warn">{problem}</div>}
        </td>
        <td>{node.toolSlug} / {node.agentId}{node.subAgentId ? ` · ${node.subAgentId}` : ''}</td>
        <td>{node.userEmail} · {node.hostname}</td>
        <td>{node.actionCount}</td>
        <td>{node.sessionId}{descendants.length > 0 ? ' (has children)' : ''}</td>
        <td>{node.startedAt?.slice(0, 19) ?? '—'}</td>
      </tr>
    );
    return [row, ...descendants.flatMap((c) => renderTree(c, depth + 1))];
  };
  const orderedRows = children.get(undefined)?.flatMap((r) => renderTree(r, 0));
  return (
    <>
      <h1><button type="button" className="link-button" onClick={onBack}>cases</button> / {d.case.title}</h1>
      <p className="muted">{d.case.id} · status {d.case.status} · owner {d.case.ownerEmail} · created {d.case.createdAt.slice(0, 19)}</p>
      {d.case.description && <p>{d.case.description}</p>}
      <p>
        <button onClick={() => downloadUrl(api.caseExportUrl(d.case.id, 'tar.gz'))}>⤓ signed bundle (.tar.gz)</button>{' '}
        <button onClick={() => downloadUrl(api.caseExportUrl(d.case.id, 'json'))}>⤓ signed bundle (.json)</button>
      </p>
      <p className="muted">Exports are metadata-only, SHA-512 indexed, and ML-DSA-65 signed using the server audit/policy key hierarchy. Raw capture content is never included.</p>

      <button type="button" aria-expanded={preview} onClick={() => setPreview(!preview)}>
        {preview ? 'Close cross-agent preview' : 'Preview cross-agent activity'}
      </button>
      {preview && <CrossAgentPreview id={id} tree={tree} />}

      <h2>Session tree ({tree.length})</h2>
      <table className="case-sessions" aria-label="Session tree">
        <thead><tr><th>session</th><th>tool / agent</th><th>owner / host</th><th>actions</th><th>id</th><th>started</th></tr></thead>
        <tbody>{orderedRows}</tbody>
      </table>

      <h2>Events ({timeline.length})</h2>
      {events.error && <ErrorState message={events.error} onRetry={events.reload} />}
      {events.loading && events.items.length === 0 && <Loading label="Loading event timeline…" />}
      {!events.loading && !events.error && timeline.length === 0 && <EmptyState>No events in this case scope.</EmptyState>}
      <table className="case-events">
        <thead><tr><th>ts</th><th>type</th><th>tool</th><th>class</th><th>agent / session</th><th>input / target</th><th>decision / outcome</th><th>evidence ref</th></tr></thead>
        <tbody>
          {timeline.map((e) => (
            <tr key={e.id} id={`case-event-${e.id}`} tabIndex={-1}>
              <td>{e.ts.slice(0, 19)}</td>
              <td className={caseEventTone(e.eventType)}>{e.eventType ?? '—'}</td>
              <td>{e.toolName}</td>
              <td>{e.toolClass}</td>
              <td style={{ overflowWrap: 'anywhere' }}>
                <div>{e.agentId}{e.subAgentId ? ` · ${e.subAgentId}` : ''}</div>
                {eventSession(e)}
              </td>
              <td>{(e.targetHost ?? e.targetPath ?? e.input ?? '').slice(0, 100)}</td>
              <td>{[e.decision, e.exitCode !== null ? `exit ${e.exitCode}` : '', e.durationMs !== null ? `${e.durationMs}ms` : ''].filter(Boolean).join(' · ') || '—'}</td>
              <td style={{ overflowWrap: 'anywhere' }}>
                {e === extra && <div className="pill">Cited event · outside loaded pages</div>}
                <code>{e.id}</code>
                {e.sourcePath && <div>{e.sourcePath}{e.sourceRecordIndex !== null ? `#${e.sourceRecordIndex}` : ''}</div>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {events.hasMore && <button onClick={events.loadMore}>Load more events</button>}

      <h2>Indicators ({d.indicators.length})</h2>
      <table>
        <thead><tr><th>type</th><th>value</th><th>count</th><th>machine / owner</th><th>last seen</th></tr></thead>
        <tbody>
          {d.indicators.map((i) => (
            <tr key={i.id}><td><span className="pill">{i.type}</span></td><td><code>{i.value}</code></td><td>{i.count}</td><td>{i.machineId} · {i.ownerEmail}</td><td>{i.lastSeenAt}</td></tr>
          ))}
        </tbody>
      </table>

      <h2>Findings ({d.findings.length})</h2>
      <div role="status">{lookingUp ? 'Loading cited event…' : notice}</div>
      <table>
        <thead><tr><th>severity</th><th>rule</th><th>status</th><th>title</th><th>occurrences</th><th>cited events</th></tr></thead>
        <tbody>
          {d.findings.map((f) => (
            <tr key={f.id}><td className={`sev-${f.severity}`}>{f.severity}</td><td>{f.rule}</td><td>{f.status}</td><td>{f.title}</td><td>{f.occurrenceCount}</td><td>{citations(f)}</td></tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

export function Cases(): ReactNode {
  const me = useData(() => api.me());
  const [selected, setSelected] = useState<string | undefined>(undefined);
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [sessionIds, setSessionIds] = useState('');
  const [machine, setMachine] = useState('');
  const [user, setUser] = useState('');
  const [tool, setTool] = useState('');
  const [createError, setCreateError] = useState('');
  const [creating, setCreating] = useState(false);
  const list = useCursorPages(
    (cursor) => api.cases(100, cursor).then((page) => ({ items: page.cases, nextCursor: page.nextCursor })),
    [],
  );
  if (selected) return <CaseInvestigation id={selected} onBack={() => setSelected(undefined)} />;
  const canCreate = me.data?.role === 'analyst' || me.data?.role === 'admin';
  const create = async (): Promise<void> => {
    setCreateError('');
    if (!title.trim()) { setCreateError('title required'); return; }
    const ids = sessionIds.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
    const body: Record<string, unknown> = { title: title.trim(), description: description.trim() || undefined };
    if (ids.length > 0) body.sessionIds = ids;
    else {
      if (machine.trim()) body.machine = machine.trim();
      if (user.trim()) body.user = user.trim();
      if (tool.trim()) body.tool = tool.trim();
      if (!body.machine && !body.user && !body.tool) {
        setCreateError('provide session IDs or at least one scope filter (machine, user, tool)');
        return;
      }
    }
    setCreating(true);
    try {
      const result = await api.createCase(body);
      setTitle(''); setDescription(''); setSessionIds(''); setMachine(''); setUser(''); setTool('');
      list.reload();
      setSelected(result.case.id);
    } catch (e) {
      setCreateError(e instanceof Error ? e.message : String(e));
    } finally {
      setCreating(false);
    }
  };
  const inputStyle = { background: 'var(--bg)', color: 'var(--text)', border: '1px solid var(--border)', padding: '.35rem' };
  return (
    <>
      <h1>Cases</h1>
      <p className="muted">Scoped investigation bundles: session tree, event timeline, indicators, findings, and signed metadata-only export. Viewers see their own cases.</p>
      {canCreate && (
        <form
          onSubmit={(e) => { e.preventDefault(); void create(); }}
          style={{ display: 'flex', flexDirection: 'column', gap: '.5rem', margin: '1rem 0', padding: '1rem', border: '1px solid var(--border)' }}
        >
          <h2>New case</h2>
          <label>title <input value={title} onChange={(e) => setTitle(e.target.value)} style={inputStyle} required /></label>
          <label>description <input value={description} onChange={(e) => setDescription(e.target.value)} style={inputStyle} /></label>
          <label>session IDs (comma/space separated) <input value={sessionIds} onChange={(e) => setSessionIds(e.target.value)} placeholder="sess_… sess_…" style={inputStyle} /></label>
          <div style={{ display: 'flex', gap: '.8rem', flexWrap: 'wrap' }}>
            <label>or machine <input value={machine} onChange={(e) => setMachine(e.target.value)} style={inputStyle} /></label>
            <label>user <input value={user} onChange={(e) => setUser(e.target.value)} style={inputStyle} /></label>
            <label>tool <input value={tool} onChange={(e) => setTool(e.target.value)} style={inputStyle} /></label>
          </div>
          {createError && <div className="error" role="alert">{createError}</div>}
          <p><button type="submit" disabled={creating}>{creating ? 'creating…' : 'create case'}</button></p>
        </form>
      )}
      {list.error && <ErrorState message={list.error} onRetry={list.reload} />}
      {list.loading && list.items.length === 0 && <Loading label="Loading cases…" />}
      {!list.loading && !list.error && list.items.length === 0 && <EmptyState>No investigation cases yet.</EmptyState>}
      <table>
        <thead><tr><th>title</th><th>status</th><th>owner</th><th>sessions</th><th>events</th><th>findings</th><th>indicators</th><th>created</th></tr></thead>
        <tbody>
          {list.items.map((r: CaseRow) => (
            <tr key={r.id}>
              <td><button type="button" className="link-button" onClick={() => setSelected(r.id)}>{r.title}</button></td>
              <td>{r.status}</td><td>{r.ownerEmail}</td>
              <td>{r.sessionCount}</td><td>{r.eventCount}</td><td>{r.findingCount}</td><td>{r.indicatorCount}</td>
              <td>{r.createdAt.slice(0, 19)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {list.hasMore && <button onClick={list.loadMore}>Load more cases</button>}
    </>
  );
}

/** Rules — signed rule catalog distribution: validate/stage signed bundles,
 * observe-only historical preview, rollout, and monotonic rollback. */
export function Rules(): ReactNode {
  const me = useData(() => api.me());
  const role = me.data?.role;
  const isAdmin = role === 'admin';
  const canOperate = role === 'analyst' || isAdmin;
  const catalog = useData(
    () => (canOperate ? api.rulesCatalog() : Promise.resolve(undefined)),
    [canOperate],
  );
  const [payloadText, setPayloadText] = useState('');
  const [actionError, setActionError] = useState('');
  const [busy, setBusy] = useState('');
  const [preview, setPreview] = useState<RulePreview | undefined>(undefined);
  const [validation, setValidation] = useState<{ signatureValid?: boolean; summary?: Record<string, number> } | undefined>(undefined);
  const [dryFilters, setDryFilters] = useState<{ machine: string; tool: string; user: string; session: string; from: string; to: string }>({
    machine: '', tool: '', user: '', session: '', from: '', to: '',
  });
  const [dryResult, setDryResult] = useState<RuleDryRunResult | undefined>(undefined);
  const [reviewNotes, setReviewNotes] = useState<Record<string, string>>({});
  if (me.loading && !me.data) {
    return (
      <>
        <h1>Rule catalog</h1>
        <Loading label="Checking rule catalog access…" />
      </>
    );
  }
  if (me.error) {
    return (
      <>
        <h1>Rule catalog</h1>
        <ErrorState message={me.error} onRetry={me.reload} />
      </>
    );
  }
  if (!canOperate) {
    return (
      <>
        <h1>Rule catalog</h1>
        <p className="muted">Signed ML-DSA-65 rule bundles with monotonic generations. Preview is observe-only; rollout and rollback are admin actions and every change is audit-logged. Sensors reject stale-generation rollback.</p>
        <EmptyState>Rule catalog management requires analyst or admin access.</EmptyState>
      </>
    );
  }
  const parsePayload = (): Record<string, unknown> => {
    const parsed = JSON.parse(payloadText) as unknown;
    if (Array.isArray(parsed)) return { rules: parsed };
    if (!parsed || typeof parsed !== 'object') throw new Error('payload must be a JSON rules array or {"rules":[...]}');
    return parsed as Record<string, unknown>;
  };
  const runAction = async (label: string, fn: () => Promise<void>): Promise<void> => {
    setActionError('');
    setBusy(label);
    try {
      await fn();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy('');
    }
  };
  const validate = (): Promise<void> => runAction('validate', async () => {
    setPreview(undefined);
    const result = await api.validateRuleCatalog(parsePayload());
    setValidation(result);
  });
  const runPreview = (): Promise<void> => runAction('preview', async () => {
    const result = await api.previewRuleCatalog(parsePayload());
    setPreview(result);
    setValidation(undefined);
  });
  const upload = (): Promise<void> => runAction('upload', async () => {
    await api.uploadRuleCatalog(parsePayload());
    catalog.reload();
  });
  const rollout = (b: RuleBundleMeta): Promise<void> => runAction(`rollout-${b.id}`, async () => {
    await api.rolloutRuleCatalog(b.id);
    catalog.reload();
  });
  const rollback = (): Promise<void> => runAction('rollback', async () => {
    await api.rollbackRuleCatalog({});
    catalog.reload();
  });
  const previewBundle = (b: RuleBundleMeta): Promise<void> => runAction(`preview-${b.id}`, async () => {
    const result = await api.previewRuleCatalog({ bundleId: b.id });
    setPreview(result);
    setValidation(undefined);
  });
  const dryRunPayload = (): Record<string, unknown> => {
    const filters: Record<string, string> = {};
    for (const [key, value] of Object.entries(dryFilters)) {
      const trimmed = value.trim();
      if (trimmed) filters[key] = trimmed;
    }
    const body: Record<string, unknown> = { filters, limit: 100, sampleLimit: 2000 };
    if (payloadText.trim()) {
      const parsed = parsePayload();
      if (parsed.rules !== undefined) body.rules = parsed.rules;
      else if (parsed.bundle && typeof parsed.bundle === 'object' && !Array.isArray(parsed.bundle)) {
        const bundle = parsed.bundle as Record<string, unknown>;
        if (bundle.rules !== undefined) body.rules = bundle.rules;
      }
      if (body.rules === undefined) throw new Error('pasted JSON must contain rules (or a bundle with rules)');
    } else if (catalog.data?.active) {
      body.bundleId = catalog.data.active.id;
    } else {
      throw new Error('paste rules JSON or activate a catalog bundle before running a dry-run');
    }
    return body;
  };
  const runDryRun = (): Promise<void> => runAction('dry-run', async () => {
    const result = await api.dryRunRuleCatalog(dryRunPayload());
    setDryResult(result);
  });
  const reviewMatch = (m: RuleDryRunMatch, label: 'false_positive' | 'true_positive'): Promise<void> => runAction(`review-${m.ruleId}-${m.eventId}`, async () => {
    const key = `${m.ruleId}|${m.eventId}`;
    await api.reviewRuleMatch({
      ruleId: m.ruleId, ruleVersion: m.ruleVersion, eventId: m.eventId,
      label, note: reviewNotes[key] ?? '',
    });
    const result = await api.dryRunRuleCatalog(dryRunPayload());
    setDryResult(result);
  });
  const superseded = (catalog.data?.bundles ?? []).filter((b) => b.status === 'superseded');
  const inputStyle = { background: 'var(--bg)', color: 'var(--text)', border: '1px solid var(--border)', padding: '.35rem' };
  return (
    <>
      <h1>Rule catalog</h1>
      <p className="muted">Signed ML-DSA-65 rule bundles with monotonic generations. Preview is observe-only; rollout and rollback are admin actions and every change is audit-logged. Sensors reject stale-generation rollback.</p>
      {catalog.error && <ErrorState message={catalog.error} onRetry={catalog.reload} />}
      {catalog.loading && !catalog.data && <Loading label="Loading rule catalog…" />}
      {catalog.data && (
        <>
          <p className="muted">
            active generation: {catalog.data.active?.generation ?? 'none (sensors keep embedded built-ins)'} · bundles: {catalog.data.summary.totalBundles} · staged: {catalog.data.summary.staged} · signing configured: {catalog.data.summary.signingConfigured ? 'yes' : 'no'}
          </p>
          {isAdmin && catalog.data.active && superseded.length > 0 && (
            <p><button type="button" disabled={Boolean(busy)} onClick={() => void rollback()}>rollback to previous generation</button></p>
          )}
          <table>
            <thead><tr><th>generation</th><th>status</th><th>rules / enabled / enforce</th><th>digest</th><th>uploaded</th><th>activated</th><th>note</th><th>actions</th></tr></thead>
            <tbody>
              {catalog.data.bundles.map((b) => (
                <tr key={b.id}>
                  <td>{b.generation}</td>
                  <td className={b.status === 'active' ? 'sev-info' : b.status === 'staged' ? 'sev-warn' : 'muted'}>{b.status}</td>
                  <td>{b.ruleCount} / {b.enabledCount} / {b.enforceCount}</td>
                  <td><code>{b.digest.slice(0, 16)}…</code></td>
                  <td>{b.uploadedBy} · {b.uploadedAt.slice(0, 19)}</td>
                  <td>{b.activatedBy ? `${b.activatedBy} · ${b.activatedAt?.slice(0, 19) ?? ''}` : '—'}</td>
                  <td>{b.note || '—'}{b.rollbackOf ? ` (rollback of ${b.rollbackOf})` : ''}</td>
                  <td>
                    <button type="button" disabled={Boolean(busy)} onClick={() => void previewBundle(b)}>preview</button>
                    {isAdmin && b.status === 'staged' && (
                      <> <button type="button" disabled={Boolean(busy)} onClick={() => void rollout(b)}>rollout</button></>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      <h2>Validate / preview / stage bundle</h2>
      <p className="muted">Paste canonical rule IR JSON: either a rules array or an object with <code>rules</code>, optional <code>note</code>, <code>generation</code>, <code>createdAt</code>, and an externally produced ML-DSA-65 <code>signature</code>/<code>digest</code>. Without a signature the server signs with the operational policy/audit key hierarchy.</p>
      <textarea
        aria-label="Signed rule bundle JSON"
        value={payloadText}
        onChange={(e) => setPayloadText(e.target.value)}
        rows={10}
        style={{ ...inputStyle, width: '100%', fontFamily: 'ui-monospace, monospace' }}
        placeholder='[{"schemaVersion":1,"id":"acme.test","version":"1.0",...}]'
      />
      <p>
        <button type="button" disabled={Boolean(busy)} onClick={() => void validate()}>validate</button>{' '}
        <button type="button" disabled={Boolean(busy)} onClick={() => void runPreview()}>preview current events</button>{' '}
        {isAdmin && <button type="button" disabled={Boolean(busy)} onClick={() => void upload()}>upload &amp; stage</button>}
      </p>
      {actionError && <div className="error" role="alert">{actionError}</div>}
      {validation && (
        <p className="muted">valid · signature verified: {validation.signatureValid ? 'yes' : 'no (unsigned input)'} · rules {validation.summary?.ruleCount ?? '—'} · enabled {validation.summary?.enabledCount ?? '—'} · enforce {validation.summary?.enforceCount ?? '—'}</p>
      )}
      {preview && (
        <>
          <h2>Preview (observe-only)</h2>
          <p className="muted">
            sample: {preview.sample.eventsEvaluated} events / {preview.sample.sessionsEvaluated} sessions ({preview.sample.windowStart ?? '—'} → {preview.sample.windowEnd ?? '—'}) ·
            diff: +{preview.diff.added.length} added, −{preview.diff.removed.length} removed, {preview.diff.changed.length} changed, {preview.diff.unchanged} unchanged
          </p>
          <p className="muted">
            enforcement projection: {preview.enforcementProjection.enforceEnabledRules} enforce-enabled rule(s), {preview.enforcementProjection.enforceRuleMatches} projected match(es). {preview.enforcementProjection.note}
          </p>
          {preview.diff.added.length > 0 && <p>added: {preview.diff.added.join(', ')}</p>}
          {preview.diff.removed.length > 0 && <p>removed: {preview.diff.removed.join(', ')}</p>}
          {preview.diff.changed.length > 0 && <p>changed: {preview.diff.changed.map((c) => `${c.id} (${c.before.version}→${c.after.version}${c.before.enforce !== c.after.enforce ? ', enforce changed' : ''})`).join(', ')}</p>}
          <table>
            <thead><tr><th>rule</th><th>severity</th><th>enforce</th><th>matches</th><th>sessions</th><th>projected enforcement</th></tr></thead>
            <tbody>
              {preview.matches.slice(0, 50).map((m) => (
                <tr key={m.ruleId}>
                  <td>{m.ruleId}</td><td>{m.severity}</td><td>{m.enforce ? 'yes' : 'no'}</td>
                  <td>{m.matches}</td><td>{m.sessions}</td><td>{m.projectedEnforcementMatches}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      {canOperate && (
        <>
          <h2>Historical dry-run &amp; false-positive review</h2>
          <p className="muted">Evaluates pasted rules (if provided) or the active catalog over filtered historical action events. Labels are saved per rule/event and audit-logged; no enforcement, findings, or activation occurs.</p>
          <div style={{ display: 'flex', gap: '.6rem', flexWrap: 'wrap', margin: '.5rem 0' }}>
            {([
              ['machine', 'machine'], ['tool', 'tool name'], ['user', 'user'], ['session', 'session'],
              ['from', 'from (UTC)'], ['to', 'to (UTC)'],
            ] as const).map(([key, label]) => (
              <label key={key} style={{ display: 'flex', flexDirection: 'column', gap: '.2rem' }}>
                <span className="muted">{label}</span>
                <input
                  type={key === 'from' || key === 'to' ? 'date' : 'text'}
                  aria-label={`Dry-run ${label}`}
                  value={dryFilters[key]}
                  onChange={(e) => setDryFilters((old) => ({ ...old, [key]: e.target.value }))}
                  style={inputStyle}
                />
              </label>
            ))}
          </div>
          <p><button type="button" disabled={Boolean(busy)} onClick={() => void runDryRun()}>run historical dry-run</button></p>
          {dryResult && (
            <>
              <p className="muted">
                sample: {dryResult.sample.eventsScanned} events / {dryResult.sample.sessionsScanned} sessions ({dryResult.sample.windowStart ?? '—'} → {dryResult.sample.windowEnd ?? '—'}) ·
                matches: {dryResult.summary.totalMatches} · false positive: {dryResult.summary.falsePositive} · true positive: {dryResult.summary.truePositive} · unreviewed: {dryResult.summary.unreviewed}
                {dryResult.sample.matchesTruncated ? ' · match list truncated' : ''}
              </p>
              <p className="muted">{dryResult.enforcementProjection.note}</p>
              <table>
                <thead><tr><th>rule</th><th>version</th><th>severity</th><th>enforce</th><th>matches</th><th>sessions</th><th>false positive</th><th>true positive</th><th>unreviewed</th></tr></thead>
                <tbody>
                  {dryResult.rules.map((r) => (
                    <tr key={r.ruleId}>
                      <td>{r.ruleId}</td><td>{r.ruleVersion}</td><td>{r.severity}</td><td>{r.enforce ? 'yes' : 'no'}</td>
                      <td>{r.matches}</td><td>{r.sessions}</td><td>{r.falsePositive}</td><td>{r.truePositive}</td><td>{r.unreviewed}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <h3>Matches for review ({dryResult.matches.length})</h3>
              {dryResult.matches.length === 0 && <EmptyState>No matches in this historical sample.</EmptyState>}
              {dryResult.matches.length > 0 && (
                <table>
                  <thead><tr><th>rule</th><th>event / time</th><th>session / machine</th><th>metadata</th><th>target / redacted input</th><th>review state</th><th>label</th></tr></thead>
                  <tbody>
                    {dryResult.matches.map((m) => {
                      const key = `${m.ruleId}|${m.eventId}`;
                      return (
                        <tr key={key}>
                          <td>{m.ruleId}<div className="muted">v{m.ruleVersion}{m.enforce ? ' · enforce-eligible' : ''}</div></td>
                          <td>{m.ts.slice(0, 19)}<div className="muted">{m.eventId}{m.eventIds.length > 1 ? ` (${m.eventIds.length} cited)` : ''}</div></td>
                          <td>{m.sessionId.slice(0, 18)}…<div className="muted">{m.machineId}</div></td>
                          <td>{m.eventType ?? m.toolClass}<div className="muted">{m.toolName} / {m.toolClass}</div></td>
                          <td>{[m.targetHost, m.targetPath].filter(Boolean).join(' · ') || '—'}<div className="muted">{(m.inputPreview ?? '').slice(0, 120)}</div></td>
                          <td>
                            {m.label ? (
                              <>
                                <span className="pill">{m.label}</span>
                                <div className="muted">{m.reviewedBy} · {m.reviewedAt?.slice(0, 19)}</div>
                                {m.note ? <div className="muted">{m.note}</div> : null}
                              </>
                            ) : <span className="muted">unreviewed</span>}
                            <input
                              aria-label={`Review note for ${m.ruleId} ${m.eventId}`}
                              placeholder="note (optional)"
                              value={reviewNotes[key] ?? ''}
                              onChange={(e) => setReviewNotes((old) => ({ ...old, [key]: e.target.value }))}
                              style={{ ...inputStyle, marginTop: '.3rem', width: '100%' }}
                            />
                          </td>
                          <td>
                            <button type="button" disabled={Boolean(busy)} onClick={() => void reviewMatch(m, 'false_positive')}>false positive</button>{' '}
                            <button type="button" disabled={Boolean(busy)} onClick={() => void reviewMatch(m, 'true_positive')}>true positive</button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </>
          )}
        </>
      )}
    </>
  );
}

export function Governance(): ReactNode {
  const reviews = useData(() => api.reviews('pending'));
  const decoys = useData(() => api.decoys());
  const attest = async (r: ReviewRow, decision: 'attest' | 'revoke'): Promise<void> => {
    await api.attestReview(r.id, decision);
    reviews.reload();
  };
  return (
    <>
      <h1>Governance</h1>
      <h2>Access reviews — pending ({reviews.data?.reviews.length ?? 0}) <ExportButton dataset="access_reviews" /></h2>
      {reviews.error && <ErrorState message={reviews.error} onRetry={reviews.reload} />}
      {reviews.loading && !reviews.data && <Loading label="Loading access reviews…" />}
      {!reviews.loading && !reviews.error && reviews.data?.reviews.length === 0 && <EmptyState>No pending access reviews.</EmptyState>}
      <table>
        <thead><tr><th>agent</th><th>owner</th><th>period</th><th>scope</th><th>decide</th></tr></thead>
        <tbody>
          {(reviews.data?.reviews ?? []).map((r) => (
            <tr key={r.id}>
              <td>{r.agentId}</td><td>{r.ownerEmail}</td>
              <td>{r.periodStart.slice(0, 10)} → {r.periodEnd.slice(0, 10)}</td>
              <td>{(r.scopeSnapshot.hosts ?? []).length} hosts · {(r.scopeSnapshot.mcpServers ?? []).length} mcp</td>
              <td>
                <button onClick={() => void attest(r, 'attest')}>attest</button>{' '}
                <button onClick={() => void attest(r, 'revoke')}>revoke</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <h2>Decoy credentials ({decoys.data?.decoys.length ?? 0})</h2>
      {decoys.error && <ErrorState message={decoys.error} onRetry={decoys.reload} />}
      {decoys.loading && !decoys.data && <Loading label="Loading decoy ledger…" />}
      {!decoys.loading && !decoys.error && decoys.data?.decoys.length === 0 && <EmptyState>No decoy credentials planted.</EmptyState>}
      <table>
        <thead><tr><th>path</th><th>machine</th><th>pattern</th><th>planted</th><th>touched</th></tr></thead>
        <tbody>
          {(decoys.data?.decoys ?? []).map((d: DecoyRow) => (
            <tr key={d.id}>
              <td>{d.path}</td><td>{d.machineId}</td><td>{d.pattern}</td>
              <td>{d.plantedAt.slice(0, 10)}</td>
              <td className={d.touchedAt ? 'sev-critical' : 'muted'}>{d.touchedAt ?? 'never'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

export function Billing(): ReactNode {
  const spend = useData(() => api.spend(30));
  const recon = useData(() => api.reconciliation(7));
  return (
    <>
      <h1>Billing</h1>
      <p className="muted">Billed spend is a separate plane from device estimates — compared, never summed.</p>
      {spend.error && <ErrorState message={spend.error} onRetry={spend.reload} />}
      {recon.error && <ErrorState message={recon.error} onRetry={recon.reload} />}
      {spend.loading && !spend.data && <Loading label="Loading billed spend…" />}
      {recon.loading && !recon.data && <Loading label="Computing reconciliation…" />}
      {!spend.loading && !spend.error && spend.data && Object.keys(spend.data.byProvider).length === 0 && (
        <EmptyState>No provider billing data yet. Configure provider credentials to compare billed spend with device coverage.</EmptyState>
      )}
      <div className="kpis">
        {Object.entries(spend.data?.byProvider ?? {}).map(([p, usd]) => (
          <div className="kpi" key={p}><b>${usd.toFixed(2)}</b><span>{p} (30d)</span></div>
        ))}
      </div>
      <h2>Reconciliation — device coverage of billed tokens (7d)</h2>
      <table>
        <thead><tr><th>provider</th><th>day</th><th>billed $</th><th>billed tokens</th><th>device tokens</th><th>coverage</th></tr></thead>
        <tbody>
          {(recon.data?.rows ?? []).map((r: ReconRow, i) => (
            <tr key={i}>
              <td>{r.provider}</td><td>{r.day}</td><td>${r.billedCostUsd.toFixed(2)}</td>
              <td>{r.billedTokens.toLocaleString()}</td><td>{r.deviceTokens.toLocaleString()}</td>
              <td>{r.coverage === null ? '—' : `${Math.round(r.coverage * 100)}%`}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <h2>Daily spend</h2>
      <table>
        <thead><tr><th>day</th><th>provider</th><th>model / line</th><th>cost</th></tr></thead>
        <tbody>
          {(spend.data?.rows ?? []).slice(0, 100).map((r: SpendRow, i) => (
            <tr key={i}>
              <td>{r.day}</td><td>{r.provider}</td><td>{r.model ?? r.lineItem ?? '—'}</td>
              <td>${r.costUsd.toFixed(4)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

/** Coverage — generated endpoint coverage matrix + per-machine checkin
 * telemetry, then the discovery surfaces (accounts, browser/assistant
 * usage metadata, supply-chain fingerprints with drift highlighting). */
export function Coverage(): ReactNode {
  const matrix = useData(() => api.coverageMatrix());
  const accounts = useData(() => api.coverageAccounts());
  const browser = useData(() => api.coverageBrowser());
  const assistant = useData(() => api.coverageAssistant());
  const supply = useData(() => api.coverageSupplyChain());
  const drifted = (cur: string | null, prev: string | null): boolean => Boolean(cur && prev && cur !== prev);
  const short = (h: string | null): string => (h ? h.slice(0, 12) : '—');
  const osv = (s: CoverageSurface): string => `${s.osVerification['darwin'] ?? '—'}/${s.osVerification['linux'] ?? '—'}/${s.osVerification['windows'] ?? '—'}`;
  return (
    <>
      <h1>Coverage</h1>
      <p className="muted">Generated endpoint coverage registry merged with per-machine checkin telemetry. Unverified, deferred, unsupported, and trust-gated capabilities are labeled explicitly.</p>
      {matrix.error && <ErrorState message={matrix.error} onRetry={matrix.reload} />}
      {matrix.loading && !matrix.data && <Loading label="Loading coverage matrix…" />}
      {matrix.data && (
        <>
          <div className="kpis">
            <div className="kpi"><b>{matrix.data.summary.surfaces}</b><span>surfaces</span></div>
            <div className="kpi"><b>{matrix.data.summary.forensic}</b><span>parser-backed</span></div>
            <div className="kpi"><b>{matrix.data.summary.live}</b><span>live</span></div>
            <div className="kpi"><b>{matrix.data.summary.preAction}</b><span>pre-action (trust-gated)</span></div>
            <div className="kpi"><b>{matrix.data.summary.managed}</b><span>managed</span></div>
            <div className="kpi"><b>{matrix.data.summary.unverified}</b><span>unverified surfaces</span></div>
            <div className="kpi"><b>{matrix.data.fleet.machinesReportingCoverage}/{matrix.data.fleet.machines}</b><span>machines reporting</span></div>
          </div>
          <ul className="muted">
            {matrix.data.notes.map((note) => <li key={note}>{note}</li>)}
          </ul>
          <h2>Endpoint coverage matrix</h2>
          <table>
            <thead><tr><th>agent</th><th>labels</th><th>enforcement / managed</th><th>OS verification (mac/linux/win)</th><th>detected machines</th><th>hook-wired</th><th>sessions / events</th><th>last observed</th><th>parser diagnostics</th></tr></thead>
            <tbody>
              {matrix.data.surfaces.map((s) => {
                const fleet = matrix.data?.fleet.agents[s.agent];
                return (
                  <tr key={s.agent}>
                    <td><b>{s.agent}</b>{s.hookAdapter ? <div className="muted">hook: {s.hookAdapter}</div> : null}</td>
                    <td>{s.labels.map((l) => <span className="pill" key={l}>{l}</span>)}</td>
                    <td>{s.enforcement}{s.managed ? ' · managed' : ''}</td>
                    <td>{osv(s)}</td>
                    <td>{fleet?.detectedMachines ?? 0}</td>
                    <td>{fleet?.hookInstalledMachines ?? 0}</td>
                    <td>{(fleet?.sessions ?? 0).toLocaleString()} / {(fleet?.events ?? 0).toLocaleString()}</td>
                    <td>{fleet?.lastObservedAt?.slice(0, 19) ?? '—'}</td>
                    <td>
                      {(fleet?.diagnostics ?? []).length === 0 ? '—' : (
                        <>
                          {(fleet?.diagnostics ?? []).slice(0, 3).map((d, i) => (
                            <div key={`${d.machineId}-${d.kind}-${i}`} className="muted">{d.hostname}: {d.kind}×{d.count}</div>
                          ))}
                          {(fleet?.diagnostics.length ?? 0) > 3 ? <div className="muted">+{(fleet?.diagnostics.length ?? 0) - 3} more</div> : null}
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>

          <h2>Per-endpoint telemetry ({matrix.data.machines.length})</h2>
          <table>
            <thead><tr><th>machine</th><th>owner</th><th>health</th><th>detected surfaces</th><th>hooks installed</th><th>diagnostics</th><th>last observed</th></tr></thead>
            <tbody>
              {matrix.data.machines.map((m) => {
                const detected = m.coverage.filter((c) => c.detected).map((c) => c.agent);
                const hooks = m.coverage.filter((c) => c.hookInstalled).map((c) => c.agent);
                const diags = m.coverage.flatMap((c) => c.diagnostics.map((d) => `${c.agent}:${d.kind}×${d.count}`));
                const lastObserved = m.coverage.map((c) => c.lastObservedAt).filter((v): v is string => Boolean(v)).sort().at(-1) ?? null;
                return (
                  <tr key={m.machineId}>
                    <td>{m.hostname}<div className="muted">{m.machineId}</div></td>
                    <td>{m.userEmail}</td>
                    <td>{m.health}</td>
                    <td>{detected.length > 0 ? detected.join(', ') : '—'}</td>
                    <td>{hooks.length > 0 ? hooks.join(', ') : '—'}</td>
                    <td>{diags.length > 0 ? diags.slice(0, 4).join(' · ') + (diags.length > 4 ? ` +${diags.length - 4}` : '') : '—'}</td>
                    <td>{lastObserved?.slice(0, 19) ?? '—'}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </>
      )}

      <h2>Discovery surfaces</h2>
      <p className="muted">Identities, web/OS assistant usage metadata, and supply-chain fingerprints beyond sessions.</p>
      {accounts.error && <ErrorState message={accounts.error} onRetry={accounts.reload} />}
      {browser.error && <ErrorState message={browser.error} onRetry={browser.reload} />}
      {assistant.error && <ErrorState message={assistant.error} onRetry={assistant.reload} />}
      {supply.error && <ErrorState message={supply.error} onRetry={supply.reload} />}
      {(accounts.loading || browser.loading || assistant.loading || supply.loading) && <Loading label="Loading discovery coverage…" />}

      <h2>App accounts ({accounts.data?.accounts.length ?? 0}) <ExportButton dataset="app_accounts" /></h2>
      <table>
        <thead><tr><th>app</th><th>account</th><th>plan</th><th>machine</th><th>seen</th></tr></thead>
        <tbody>
          {(accounts.data?.accounts ?? []).map((a) => (
            <tr key={a.id}>
              <td>{a.app}</td><td>{a.accountEmail}</td><td>{a.plan ?? '—'}</td>
              <td>{a.machineId}</td><td>{a.lastSeenAt.slice(0, 10)}</td>
            </tr>
          ))}
        </tbody>
      </table>

      <h2>Browser AI-chat usage ({browser.data?.usage.length ?? 0}) <ExportButton dataset="browser_usage" /></h2>
      <p className="muted">Allowlisted domains only — visit counts and days, never URLs or content.</p>
      <table>
        <thead><tr><th>domain</th><th>browser</th><th>visits</th><th>first</th><th>last</th><th>machine</th></tr></thead>
        <tbody>
          {(browser.data?.usage ?? []).map((u) => (
            <tr key={u.id}>
              <td>{u.domain}</td><td>{u.browser}</td><td>{u.visits.toLocaleString()}</td>
              <td>{u.firstDay}</td><td>{u.lastDay}</td><td>{u.machineId}</td>
            </tr>
          ))}
        </tbody>
      </table>

      <h2>OS assistant usage ({assistant.data?.usage.length ?? 0}) <ExportButton dataset="assistant_usage" /></h2>
      <table>
        <thead><tr><th>bundle</th><th>uses</th><th>first</th><th>last</th><th>machine</th></tr></thead>
        <tbody>
          {(assistant.data?.usage ?? []).map((u) => (
            <tr key={u.id}>
              <td>{u.bundleId}</td><td>{u.uses.toLocaleString()}</td>
              <td>{u.firstDay}</td><td>{u.lastDay}</td><td>{u.machineId}</td>
            </tr>
          ))}
        </tbody>
      </table>

      <h2>Supply-chain fingerprints</h2>
      <p className="muted">Hashes only — content never ships. A changed hash since the previous scan is highlighted (drift finding).</p>
      <table>
        <thead><tr><th>kind</th><th>tool</th><th>name / event</th><th>hash</th><th>prev</th><th>machine</th></tr></thead>
        <tbody>
          {(supply.data?.skills ?? []).map((s) => (
            <tr key={s.id} className={drifted(s.contentHash, s.prevContentHash) ? 'sev-high' : ''}>
              <td>skill</td><td>{s.tool}</td><td>{s.name}</td>
              <td>{short(s.contentHash)}</td><td>{short(s.prevContentHash)}</td><td>{s.machineId}</td>
            </tr>
          ))}
          {(supply.data?.hooks ?? []).map((h) => (
            <tr key={h.id} className={drifted(h.contentHash, h.prevContentHash) ? 'sev-high' : ''}>
              <td>hook</td><td>{h.tool}</td><td>{h.event}</td>
              <td>{short(h.contentHash)}</td><td>{short(h.prevContentHash)}</td><td>{h.machineId}</td>
            </tr>
          ))}
          {(supply.data?.mcp ?? []).map((m) => (
            <tr key={m.id} className={drifted(m.binaryHash, m.prevBinaryHash) ? 'sev-high' : ''}>
              <td>mcp</td><td>{m.tool}</td><td>{m.name}</td>
              <td>{short(m.binaryHash)}</td><td>{short(m.prevBinaryHash)}</td><td>{m.machineId}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}
