/**
 * Additional dashboard pages — wiring the existing, tested API surface
 * into the SPA: sessions/actions browser, governance (reviews, decoys),
 * billing (spend + reconciliation), exports. Pure frontend; no new
 * backend endpoints.
 */
import { useState } from 'react';
import type { ReactNode } from 'react';
import { api, getToken } from './api.js';
import type { SessionRow, ReviewRow, DecoyRow, SpendRow, ReconRow, BrowseFilters, IndicatorFilters, IndicatorPivot, CaseRow, CaseDetail, CaseSessionTree } from './api.js';
import { useData, useCursorPages } from './hooks.js';
import { Loading, EmptyState, ErrorState } from './states.js';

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

function CaseInvestigation({ id, onBack }: { id: string; onBack: () => void }): ReactNode {
  const detail = useData(() => api.caseDetail(id), [id]);
  const events = useCursorPages(
    (cursor) => api.caseEvents(id, 200, cursor)
      .then((page) => ({ items: page.events, nextCursor: page.nextCursor })),
    [id],
  );
  if (detail.loading && !detail.data) return <><button onClick={onBack}>cases</button><Loading label="Loading case investigation…" /></>;
  if (detail.error) return <><button onClick={onBack}>cases</button><ErrorState message={detail.error} onRetry={detail.reload} /></>;
  const d = detail.data as CaseDetail;
  const tree = d.sessionTree;
  const childIds = new Set(tree.map((s) => s.parentSessionId).filter((x): x is string => Boolean(x)));
  const roots = tree.filter((s) => !s.parentSessionId || !tree.some((p) => p.sessionId === s.parentSessionId));
  const renderTree = (node: CaseSessionTree, depth: number): ReactNode[] => {
    const children = tree.filter((s) => s.parentSessionId === node.sessionId);
    const row = (
      <tr key={`${node.sessionId}-${depth}`}>
        <td style={{ paddingLeft: `${depth * 1.2}rem` }}>{depth > 0 ? '↳ ' : ''}{node.externalSessionId}</td>
        <td>{node.toolSlug} / {node.agentId}{node.subAgentId ? ` · ${node.subAgentId}` : ''}</td>
        <td>{node.userEmail} · {node.hostname}</td>
        <td>{node.actionCount}</td>
        <td>{node.sessionId}{childIds.has(node.sessionId) ? ' (has children)' : ''}</td>
        <td>{node.startedAt?.slice(0, 19) ?? '—'}</td>
      </tr>
    );
    return [row, ...children.flatMap((c) => renderTree(c, depth + 1))];
  };
  const orderedRows = tree.length === 0
    ? []
    : roots.flatMap((r) => renderTree(r, 0));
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

      <h2>Session tree ({tree.length})</h2>
      <table>
        <thead><tr><th>session</th><th>tool / agent</th><th>owner / host</th><th>actions</th><th>id</th><th>started</th></tr></thead>
        <tbody>{orderedRows}</tbody>
      </table>

      <h2>Events ({events.items.length})</h2>
      {events.error && <ErrorState message={events.error} onRetry={events.reload} />}
      {events.loading && events.items.length === 0 && <Loading label="Loading event timeline…" />}
      {!events.loading && !events.error && events.items.length === 0 && <EmptyState>No events in this case scope.</EmptyState>}
      <table>
        <thead><tr><th>ts</th><th>type</th><th>tool</th><th>class</th><th>session</th><th>input / target</th><th>decision / outcome</th><th>evidence ref</th></tr></thead>
        <tbody>
          {events.items.map((e) => (
            <tr key={e.id}>
              <td>{e.ts.slice(0, 19)}</td>
              <td className={caseEventTone(e.eventType)}>{e.eventType ?? '—'}</td>
              <td>{e.toolName}</td>
              <td>{e.toolClass}</td>
              <td>{e.sessionId.slice(0, 18)}…</td>
              <td>{(e.targetHost ?? e.targetPath ?? e.input ?? '').slice(0, 100)}</td>
              <td>{[e.decision, e.exitCode !== null ? `exit ${e.exitCode}` : '', e.durationMs !== null ? `${e.durationMs}ms` : ''].filter(Boolean).join(' · ') || '—'}</td>
              <td>{e.sourcePath ? `${e.sourcePath}${e.sourceRecordIndex !== null ? `#${e.sourceRecordIndex}` : ''}` : '—'}</td>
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
      <table>
        <thead><tr><th>severity</th><th>rule</th><th>status</th><th>title</th><th>occurrences</th></tr></thead>
        <tbody>
          {d.findings.map((f) => (
            <tr key={f.id}><td className={`sev-${f.severity}`}>{f.severity}</td><td>{f.rule}</td><td>{f.status}</td><td>{f.title}</td><td>{f.occurrenceCount}</td></tr>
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

/** Coverage — the discovery surfaces: app accounts, browser/assistant
 * usage metadata, supply-chain fingerprints with drift highlighting. */
export function Coverage(): ReactNode {
  const accounts = useData(() => api.coverageAccounts());
  const browser = useData(() => api.coverageBrowser());
  const assistant = useData(() => api.coverageAssistant());
  const supply = useData(() => api.coverageSupplyChain());
  const drifted = (cur: string | null, prev: string | null): boolean => Boolean(cur && prev && cur !== prev);
  const short = (h: string | null): string => (h ? h.slice(0, 12) : '—');
  return (
    <>
      <h1>Coverage</h1>
      <p className="muted">Discovery surfaces beyond sessions: identities, web/OS assistant usage (metadata only), supply-chain fingerprints.</p>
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
