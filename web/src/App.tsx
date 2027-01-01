import { useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { api, getToken, setToken } from './api.js';
import type { FindingRow, AgentRow, Agent360, MachineRow, PostureMachine, Projection, HoldRow } from './api.js';
import { useData, useCursorPages } from './hooks.js';
import { Sparkline } from './sparkline.js';
import { Loading, EmptyState, ErrorState, ErrorBoundary } from './states.js';
import { Sessions, Actions, Governance, Billing, Coverage, Indicators, Cases, Rules, ExportButton } from './pages.js';

type Page = 'overview' | 'sessions' | 'actions' | 'findings' | 'indicators' | 'cases' | 'rules' | 'agents' | 'machines' | 'posture' | 'policy' | 'holds' | 'governance' | 'billing' | 'coverage';
type Theme = 'dark' | 'light';
const THEME_KEY = 'aperture.theme';

function initialTheme(): Theme {
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === 'dark' || saved === 'light') return saved;
  } catch { /* storage unavailable: fall through to system preference */ }
  return window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
}

function Login({ onOk }: { onOk: () => void }): ReactNode {
  const [token, setTok] = useState('');
  const [err, setErr] = useState('');
  const submit = async (): Promise<void> => {
    setToken(token.trim());
    try {
      await api.me();
      onOk();
    } catch {
      setErr('Token rejected — check APERTURE_TOKENS or mint a user token.');
    }
  };
  return (
    <main className="login">
      <form onSubmit={(e) => { e.preventDefault(); void submit(); }}>
        <h1>Aperture</h1>
        <p className="muted">Agentic security observability. Enter an API token (sensor token or user token).</p>
        <input
          type="password"
          aria-label="API token"
          autoComplete="off"
          value={token}
          placeholder="apt_… or sensor token"
          onChange={(e) => setTok(e.target.value)}
        />
        {err && <div className="error" role="alert">{err}</div>}
        <button type="submit">Sign in</button>
        <p className="muted" style={{ marginTop: '1rem' }}>
          or <a href="/auth/oidc/login">sign in with your identity provider</a> (when configured)
        </p>
      </form>
    </main>
  );
}

function Overview(): ReactNode {
  // Live updates: 30s polling (plan K) — no SSE infrastructure needed.
  const stats = useData(() => api.stats(), [], 30_000);
  const findings = useData(() => api.findings('open'), [], 30_000);
  const activity = useData(() => api.activityTrend(30), [], 60_000);
  const spend = useData(() => api.spendTrend(30), [], 60_000);
  const open = findings.data?.findings ?? [];
  return (
    <>
      <h1>Overview</h1>
      {stats.error && <ErrorState message={stats.error} onRetry={stats.reload} />}
      {findings.error && <ErrorState message={findings.error} onRetry={findings.reload} />}
      {(stats.loading || findings.loading) && !stats.data && <Loading label="Loading fleet overview…" />}
      <div className="kpis">
        <div className="kpi"><b>{stats.data?.sessions ?? '—'}</b><span>sessions</span></div>
        <div className="kpi"><b>{stats.data?.actions ?? '—'}</b><span>actions</span></div>
        <div className="kpi"><b>{stats.data?.machines ?? '—'}</b><span>machines</span></div>
        <div className="kpi"><b>{open.length}</b><span>open findings</span></div>
      </div>
      <div style={{ display: 'flex', gap: '2rem', flexWrap: 'wrap', margin: '1rem 0' }}>
        <Sparkline title="actions / day (30d)" points={(activity.data?.actions ?? []).map((p) => ({ day: p.day, value: p.count }))} />
        <Sparkline title="new findings / day (30d)" points={(activity.data?.newFindings ?? []).map((p) => ({ day: p.day, value: p.count }))} color="#e5484d" />
        <Sparkline title="billed $ / day (30d)" points={(spend.data?.spend ?? []).map((p) => ({ day: p.day, value: p.costUsd }))} color="#46a758" />
      </div>
      {!findings.loading && !findings.error && open.length === 0 && <EmptyState>No open findings. The fleet is quiet.</EmptyState>}
      {open.length > 0 && (
        <>
          <h2>Latest open findings</h2>
          <table>
            <thead><tr><th>severity</th><th>rule</th><th>title</th><th>seen</th></tr></thead>
            <tbody>
              {open.slice(0, 10).map((f) => (
                <tr key={f.id}>
                  <td className={`sev-${f.severity}`}>{f.severity}</td>
                  <td>{f.rule}</td><td>{f.title}</td><td>×{f.occurrenceCount}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </>
  );
}

function FindingExplanation({ rule, evidence }: Pick<FindingRow, 'rule' | 'evidence'>): ReactNode {
  const events = evidence?.matchedEvents;
  if (!events || typeof events !== 'object' || evidence?.truncated) return null;
  if (rule !== 'trifecta_session' && rule !== 'injection_sequence') return null;
  const sequence = rule === 'injection_sequence';
  const labels = sequence
    ? { untrusted_content: 'Potential exposure to untrusted content', followup: 'Follow-up action' }
    : {
        private_data_reach: 'Possible access to private data',
        untrusted_content: 'Potential exposure to untrusted content',
        egress_path: 'Possible outbound connection',
      };
  const items = Object.entries(labels).map(([key, label]) => {
    const id = (events as Record<string, unknown>)[key];
    if (typeof id !== 'string' || !/^evt_[0-9a-f]{16,64}$/.test(id)) return null;
    return <li key={key}>{label} · <code>{id}</code></li>;
  });
  if (items.includes(null)) return null;
  return (
    <>
      <h2>Why this matched</h2>
      {sequence ? <ol>{items}</ol> : <ul>{items}</ul>}
      <p className="muted">{sequence
        ? 'Check the event order and whether the content influenced the action.'
        : 'All three signals appeared in one session. One event can account for several signals.'}</p>
    </>
  );
}

export function Findings(): ReactNode {
  const [sev, setSev] = useState<string>('');
  const [selected, setSelected] = useState<FindingRow | undefined>(undefined);
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const drawerRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!selected) return;
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : undefined;
    const root = drawerRef.current;
    requestAnimationFrame(() => root?.querySelector<HTMLElement>('button')?.focus());
    const onKey = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') {
        setSelected(undefined);
        return;
      }
      if (event.key !== 'Tab' || !root) return;
      const nodes = [...root.querySelectorAll<HTMLElement>('button, [href], input, [tabindex="0"]')]
        .filter((el) => !el.hasAttribute('disabled'));
      const first = nodes[0];
      const last = nodes[nodes.length - 1];
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last?.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first?.focus(); }
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      previous?.focus();
    };
  }, [selected]);
  const list = useCursorPages(
    (cursor) => api.findings(undefined, sev || undefined, cursor, 100)
      .then((page) => ({ items: page.findings, nextCursor: page.nextCursor })),
    [sev],
  );
  const toggle = (id: string): void => {
    setChecked((old) => {
      const next = new Set(old);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  };
  const act = async (f: FindingRow, action: 'acknowledge' | 'resolve' | 'ignore'): Promise<void> => {
    await api.decideFinding(f.id, action);
    setChecked((old) => { const next = new Set(old); next.delete(f.id); return next; });
    list.reload();
  };
  const bulkAcknowledge = async (): Promise<void> => {
    const ids = [...checked].filter((id) => list.items.some((f) => f.id === id && f.status === 'open'));
    if (ids.length === 0) return;
    await api.bulkFindings(ids, 'acknowledge');
    setChecked(new Set());
    list.reload();
  };
  const openOnPage = list.items.filter((f) => f.status === 'open');
  return (
    <>
      <h1>Findings <ExportButton dataset="findings" /></h1>
      <p className="muted">Leads for a human, not proof. Every decision is audit-logged. Click a title to inspect redacted evidence.</p>
      <p>
        {['', 'critical', 'high', 'warn', 'info'].map((s) => (
          <button key={s} onClick={() => { setSev(s); setChecked(new Set()); }} style={sev === s ? { borderColor: 'var(--accent)' } : {}}>
            {s || 'all'}
          </button>
        ))}
      </p>
      {checked.size > 0 && (
        <p>
          <button onClick={() => void bulkAcknowledge()}>ack selected ({checked.size})</button>{' '}
          <button onClick={() => setChecked(new Set())}>clear selection</button>
        </p>
      )}
      {list.error && <ErrorState message={list.error} onRetry={list.reload} />}
      {list.loading && list.items.length === 0 && <Loading label="Loading findings…" />}
      {!list.loading && !list.error && list.items.length === 0 && <EmptyState>No findings in this view. That’s a good sign — keep the sensor running.</EmptyState>}
      <table>
        <thead><tr><th><span className="sr-only">Select</span></th><th>severity</th><th>rule</th><th>status</th><th>title</th><th>×</th><th>actions</th></tr></thead>
        <tbody>
          {list.items.map((f) => (
            <tr key={f.id}>
              <td>
                {f.status === 'open' && (
                  <input type="checkbox" checked={checked.has(f.id)} onChange={() => toggle(f.id)} aria-label={`Select ${f.id}`} />
                )}
              </td>
              <td className={`sev-${f.severity}`}>{f.severity}</td>
              <td>{f.rule}</td><td>{f.status}</td>
              <td><button type="button" className="link-button" onClick={() => setSelected(f)}>{f.title}</button></td>
              <td>{f.occurrenceCount}</td>
              <td>
                {f.status === 'open' && (
                  <>
                    <button onClick={() => void act(f, 'acknowledge')}>ack</button>{' '}
                    <button onClick={() => void act(f, 'resolve')}>resolve</button>{' '}
                    <button onClick={() => void act(f, 'ignore')}>ignore</button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {openOnPage.length > 0 && (
        <p>
          <button onClick={() => setChecked(new Set(openOnPage.map((f) => f.id)))}>select open on page</button>
        </p>
      )}
      {list.error && <div className="error">{list.error}</div>}
      {list.loading && <p className="muted">Loading…</p>}
      {list.hasMore && <button onClick={list.loadMore}>Load more findings</button>}
      {selected && (
        <>
          <div className="drawer-backdrop" aria-hidden="true" onClick={() => setSelected(undefined)} />
          <div ref={drawerRef} className="drawer" role="dialog" aria-modal="true" aria-labelledby="finding-evidence-title">
            <div style={{ display: 'flex', justifyContent: 'space-between', gap: '1rem' }}>
              <h1 id="finding-evidence-title">Finding evidence</h1>
              <button onClick={() => setSelected(undefined)}>close</button>
            </div>
            <p className={`sev-${selected.severity}`}>{selected.severity} · {selected.rule}</p>
            <p>{selected.title}</p>
            <table>
              <tbody>
                <tr><th>status</th><td>{selected.status}</td></tr>
                <tr><th>occurrences</th><td>{selected.occurrenceCount}</td></tr>
                <tr><th>agent</th><td>{selected.agentId ?? '—'}</td></tr>
                <tr><th>machine</th><td>{selected.machineId ?? '—'}</td></tr>
                <tr><th>owner</th><td>{selected.ownerEmail ?? '—'}</td></tr>
                <tr><th>first seen</th><td>{selected.firstSeenAt}</td></tr>
                <tr><th>last seen</th><td>{selected.lastSeenAt}</td></tr>
              </tbody>
            </table>
            <FindingExplanation rule={selected.rule} evidence={selected.evidence} />
            <h2>Evidence (redacted)</h2>
            <pre>{selected.evidence ? JSON.stringify(selected.evidence, null, 2) : 'No evidence stored.'}</pre>
          </div>
        </>
      )}
    </>
  );
}

function Agents(): ReactNode {
  const list = useData(() => api.agents());
  const [selected, setSelected] = useState<AgentRow | undefined>(undefined);
  const detail = useData(
    () => (selected ? api.agent360(selected.id) : Promise.resolve(undefined as unknown as Agent360)),
    [selected?.id],
  );
  if (selected && detail.data) {
    const d = detail.data;
    return (
      <>
        <h1><button type="button" className="link-button" onClick={() => setSelected(undefined)}>agents</button> / {d.agent.agentId}</h1>
        <p className="muted">owner: {d.agent.ownerEmail} · machine: {d.agent.hostname}</p>
        <h2>Reach</h2>
        <p>{d.reach.hosts.length > 0 ? d.reach.hosts.map((h) => <span className="pill" key={h}>{h}</span>) : <span className="muted">no egress hosts observed</span>}</p>
        <p className="muted">{d.reach.mcpServers.length} MCP servers · {d.agent.sessionCount} sessions · {d.agent.actionCount} actions</p>
        <h2>Recent actions</h2>
        <table>
          <thead><tr><th>ts</th><th>tool</th><th>class</th><th>input</th></tr></thead>
          <tbody>
            {d.recentActions.map((a) => (
              <tr key={a.id}>
                <td>{a.ts}</td><td>{a.toolName}</td>
                <td className={a.toolClass === 'dangerous' || a.toolClass === 'destructive' ? 'sev-high' : 'muted'}>{a.toolClass}</td>
                <td>{(a.input ?? '').slice(0, 100)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </>
    );
  }
  return (
    <>
      <h1>Agents</h1>
      {list.error && <ErrorState message={list.error} onRetry={list.reload} />}
      {list.loading && !list.data && <Loading label="Loading agents…" />}
      {!list.loading && !list.error && list.data?.agents.length === 0 && <EmptyState>No agent sessions recorded yet.</EmptyState>}
      <table>
        <thead><tr><th>agent</th><th>owner</th><th>machine</th><th>sessions</th><th>actions</th></tr></thead>
        <tbody>
          {(list.data?.agents ?? []).map((a) => (
            <tr key={a.id}>
              <td><button type="button" className="link-button" onClick={() => setSelected(a)}>{a.agentId}</button></td>
              <td>{a.ownerEmail}</td><td>{a.hostname}</td><td>{a.sessionCount}</td><td>{a.actionCount}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function Machines(): ReactNode {
  const { data, error, loading, reload } = useData(() => api.machines());
  return (
    <>
      <h1>Machines</h1>
      {error && <ErrorState message={error} onRetry={reload} />}
      {loading && !data && <Loading label="Loading machines…" />}
      {!loading && !error && data?.machines.length === 0 && <EmptyState>No machine check-ins yet. Start a sensor and configure its server URL.</EmptyState>}
      <table>
        <thead><tr><th>health</th><th>hostname</th><th>owner</th><th>interval</th><th>last checkin</th><th>sources</th></tr></thead>
        <tbody>
          {(data?.machines ?? []).map((m: MachineRow) => (
            <tr key={m.machineId}>
              <td className={`health-${m.health}`}>{m.health}</td>
              <td>{m.hostname}</td><td>{m.userEmail}</td><td>{m.intervalMinutes}m</td>
              <td>{m.lastCheckin ?? 'never'}</td><td>{(m.sourcesPresent ?? []).join(', ')}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function Posture(): ReactNode {
  const { data, error, loading, reload } = useData(() => api.posture());
  return (
    <>
      <h1>Credential posture</h1>
      <p className="muted">Deterministic grades from exposure, age, and configuration signals. Worst first.</p>
      {error && <ErrorState message={error} onRetry={reload} />}
      {loading && !data && <Loading label="Scoring credential posture…" />}
      {!loading && !error && data?.machines.length === 0 && <EmptyState>No posture observations yet — nothing has reported credential exposures.</EmptyState>}
      <table>
        <thead><tr><th>grade</th><th>score</th><th>machine</th><th>creds</th><th>world-readable</th><th>&gt;30d</th><th>inline MCP</th><th>remote hooks</th></tr></thead>
        <tbody>
          {(data?.machines ?? []).map((m: PostureMachine) => (
            <tr key={m.machineId}>
              <td className={`grade-${m.grade}`}>{m.grade}</td><td>{m.score}</td><td>{m.machineId}</td>
              <td>{m.credentials}</td><td>{m.worldReadable}</td><td>{m.agedOver30d}</td>
              <td>{m.inlineMcpSecrets}</td><td>{m.remoteScriptHooks}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function Policy(): ReactNode {
  const { data, error, loading, reload } = useData(() => api.projection());
  const p: Projection | undefined = data;
  return (
    <>
      <h1>Policy — observe mode</h1>
      <p className="muted">What the policy <b>would</b> do; execution unchanged. This projection is the enforcement evidence.</p>
      {error && <ErrorState message={error} onRetry={reload} />}
      {loading && !data && <Loading label="Building policy projection…" />}
      {!loading && !error && p && p.total === 0 && <EmptyState>No actions evaluated yet. Policy projections appear after the first ingest.</EmptyState>}
      <div className="kpis">
        {Object.entries(p?.byDecision ?? {}).map(([d, n]) => (
          <div className="kpi" key={d}><b>{n}</b><span>{d}</span></div>
        ))}
      </div>
      <h2>By class</h2>
      <table>
        <thead><tr><th>class</th><th>decisions</th></tr></thead>
        <tbody>
          {Object.entries(p?.byClass ?? {}).map(([cls, ds]) => (
            <tr key={cls}><td>{cls}</td><td>{Object.entries(ds).map(([d, n]) => `${d}: ${n}`).join(' · ')}</td></tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function Holds(): ReactNode {
  const { data, error, loading, reload } = useData(() => api.holds());
  const decide = async (h: HoldRow, decision: 'approve' | 'deny'): Promise<void> => {
    await api.decideHold(h.id, decision);
    reload();
  };
  return (
    <>
      <h1>Approval holds</h1>
      <p className="muted">Decisions are recorded in the system of record with the actor. Approving a STEP_UP hold grants a time-boxed, agent+class-scoped exception (4h) — never a blanket allow.</p>
      {error && <ErrorState message={error} onRetry={reload} />}
      {loading && !data && <Loading label="Loading approval holds…" />}
      {!loading && !error && data?.holds.length === 0 && <EmptyState>No pending approval holds. The queue is clear.</EmptyState>}
      <table>
        <thead><tr><th>source</th><th>title</th><th>scope</th><th>owner</th><th>expires</th><th>decide</th></tr></thead>
        <tbody>
          {(data?.holds ?? []).map((h) => (
            <tr key={h.id}>
              <td>{h.context?.stepUp ? <span className="pill sev-high">step_up</span> : h.sourceKind}</td>
              <td>{h.title}</td>
              <td>{h.context?.toolClass ?? '—'}</td>
              <td>{h.ownerEmail ?? 'unassigned'}</td>
              <td>{h.expiresAt ?? '—'}</td>
              <td>
                <button onClick={() => void decide(h, 'approve')}>approve</button>{' '}
                <button onClick={() => void decide(h, 'deny')}>deny</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

const PAGES: { id: Page; label: string; el: () => ReactNode }[] = [
  { id: 'overview', label: 'overview', el: Overview },
  { id: 'sessions', label: 'sessions', el: Sessions },
  { id: 'actions', label: 'actions', el: Actions },
  { id: 'findings', label: 'findings', el: Findings },
  { id: 'indicators', label: 'indicators', el: Indicators },
  { id: 'cases', label: 'cases', el: Cases },
  { id: 'rules', label: 'rules', el: Rules },
  { id: 'agents', label: 'agents', el: Agents },
  { id: 'machines', label: 'machines', el: Machines },
  { id: 'posture', label: 'posture', el: Posture },
  { id: 'policy', label: 'policy', el: Policy },
  { id: 'holds', label: 'holds', el: Holds },
  { id: 'governance', label: 'governance', el: Governance },
  { id: 'billing', label: 'billing', el: Billing },
  { id: 'coverage', label: 'coverage', el: Coverage },
];

function readFragmentToken(): string {
  // OIDC callback hands the token via URL fragment (never sent to
  // servers/logs); store it and clean the URL.
  const m = /[#&]token=([^&]+)/.exec(window.location.hash);
  if (m?.[1]) {
    setToken(decodeURIComponent(m[1]));
    history.replaceState(null, '', window.location.pathname);
    return m[1];
  }
  return '';
}

export function App(): ReactNode {
  const [theme, setTheme] = useState<Theme>(initialTheme);
  const [authed, setAuthed] = useState(Boolean(readFragmentToken() || getToken()));
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem(THEME_KEY, theme); } catch { /* storage unavailable: theme still applies this session */ }
  }, [theme]);
  const [page, setPage] = useState<Page>('overview');
  if (!authed) return <Login onOk={() => setAuthed(true)} />;
  const current = PAGES.find((p) => p.id === page) ?? PAGES[0]!;
  // Mount the selected page as a component. Calling current.el()
  // directly merges its hooks into App's hook list, so navigating
  // between pages with different hook counts corrupts React state.
  const Current = current.el;
  const navigate = (id: Page): void => {
    setPage(id);
    // Move focus to the new page so keyboard/screen-reader users do not
    // stay on the navigation control after a client-side route change.
    requestAnimationFrame(() => document.getElementById('main-content')?.focus());
  };
  return (
    <div className="shell">
      <a className="skip-link" href="#main-content">Skip to content</a>
      <nav aria-label="Dashboard pages">
        <div className="brand">◉ aperture</div>
        <button
          type="button"
          className="theme-toggle"
          onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
          aria-label={`theme: ${theme}; switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
        >
          ◐ theme: {theme}
        </button>
        {PAGES.map((p) => (
          <button
            key={p.id}
            type="button"
            className={p.id === page ? 'active' : ''}
            aria-current={p.id === page ? 'page' : undefined}
            onClick={() => navigate(p.id)}
          >
            {p.label}
          </button>
        ))}
        <button type="button" onClick={() => { setToken(''); setAuthed(false); }}>sign out</button>
      </nav>
      <main id="main-content" tabIndex={-1}><ErrorBoundary key={page}><Current /></ErrorBoundary></main>
    </div>
  );
}
