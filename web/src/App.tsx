import { useState } from 'react';
import type { ReactNode } from 'react';
import { api, getToken, setToken } from './api.js';
import type { FindingRow, AgentRow, Agent360, MachineRow, PostureMachine, Projection, HoldRow } from './api.js';
import { useData } from './hooks.js';
import { Sparkline } from './sparkline.js';
import { Sessions, Actions, Governance, Billing, Coverage, ExportButton } from './pages.js';

type Page = 'overview' | 'sessions' | 'actions' | 'findings' | 'agents' | 'machines' | 'posture' | 'policy' | 'holds' | 'governance' | 'billing' | 'coverage';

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
    <div className="login">
      <h1>Aperture</h1>
      <p className="muted">Agentic security observability. Enter an API token (sensor token or user token).</p>
      <input
        type="password"
        value={token}
        placeholder="apt_… or sensor token"
        onChange={(e) => setTok(e.target.value)}
        onKeyDown={(e) => { if (e.key === 'Enter') void submit(); }}
      />
      {err && <div className="error">{err}</div>}
      <button onClick={() => void submit()}>Sign in</button>
      <p className="muted" style={{ marginTop: '1rem' }}>
        or <a href="/auth/oidc/login">sign in with your identity provider</a> (when configured)
      </p>
    </div>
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
  );
}

function Findings(): ReactNode {
  const [sev, setSev] = useState<string>('');
  const { data, error, reload } = useData(() => api.findings());
  const act = async (f: FindingRow, action: 'acknowledge' | 'resolve' | 'ignore'): Promise<void> => {
    await api.decideFinding(f.id, action);
    reload();
  };
  if (error) return <div className="error">{error}</div>;
  const rows = (data?.findings ?? []).filter((f) => !sev || f.severity === sev);
  return (
    <>
      <h1>Findings <ExportButton dataset="findings" /></h1>
      <p className="muted">Leads for a human, not proof. Every decision is audit-logged.</p>
      <p>
        {['', 'critical', 'high', 'warn', 'info'].map((s) => (
          <button key={s} onClick={() => setSev(s)} style={sev === s ? { borderColor: 'var(--accent)' } : {}}>
            {s || 'all'}
          </button>
        ))}
      </p>
      <table>
        <thead><tr><th>severity</th><th>rule</th><th>status</th><th>title</th><th>×</th><th>actions</th></tr></thead>
        <tbody>
          {rows.map((f) => (
            <tr key={f.id}>
              <td className={`sev-${f.severity}`}>{f.severity}</td>
              <td>{f.rule}</td><td>{f.status}</td><td>{f.title}</td><td>{f.occurrenceCount}</td>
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
        <h1><a onClick={() => setSelected(undefined)}>agents</a> / {d.agent.agentId}</h1>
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
      <table>
        <thead><tr><th>agent</th><th>owner</th><th>machine</th><th>sessions</th><th>actions</th></tr></thead>
        <tbody>
          {(list.data?.agents ?? []).map((a) => (
            <tr key={a.id}>
              <td><a onClick={() => setSelected(a)}>{a.agentId}</a></td>
              <td>{a.ownerEmail}</td><td>{a.hostname}</td><td>{a.sessionCount}</td><td>{a.actionCount}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function Machines(): ReactNode {
  const { data } = useData(() => api.machines());
  return (
    <>
      <h1>Machines</h1>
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
  const { data } = useData(() => api.posture());
  return (
    <>
      <h1>Credential posture</h1>
      <p className="muted">Deterministic grades from exposure, age, and configuration signals. Worst first.</p>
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
  const { data } = useData(() => api.projection());
  const p: Projection | undefined = data;
  return (
    <>
      <h1>Policy — observe mode</h1>
      <p className="muted">What the policy <b>would</b> do; execution unchanged. This projection is the enforcement evidence.</p>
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
  const { data, reload } = useData(() => api.holds());
  const decide = async (h: HoldRow, decision: 'approve' | 'deny'): Promise<void> => {
    await api.decideHold(h.id, decision);
    reload();
  };
  return (
    <>
      <h1>Approval holds</h1>
      <p className="muted">Decisions are recorded in the system of record with the actor. Approving a STEP_UP hold grants a time-boxed, agent+class-scoped exception (4h) — never a blanket allow.</p>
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
  const [authed, setAuthed] = useState(Boolean(readFragmentToken() || getToken()));
  const [page, setPage] = useState<Page>('overview');
  if (!authed) return <Login onOk={() => setAuthed(true)} />;
  const current = PAGES.find((p) => p.id === page) ?? PAGES[0]!;
  // Mount the selected page as a component. Calling current.el()
  // directly merges its hooks into App's hook list, so navigating
  // between pages with different hook counts corrupts React state.
  const Current = current.el;
  return (
    <div className="shell">
      <nav>
        <div className="brand">◉ aperture</div>
        {PAGES.map((p) => (
          <a key={p.id} className={p.id === page ? 'active' : ''} onClick={() => setPage(p.id)}>
            {p.label}
          </a>
        ))}
        <a onClick={() => { setToken(''); setAuthed(false); }}>sign out</a>
      </nav>
      <main><Current /></main>
    </div>
  );
}
