/**
 * API client — mirrors the server's Zod shapes one-to-one (house rule:
 * the web bundle stays pure-frontend; deliberate copy, not import).
 * Token stored in sessionStorage; every request carries it.
 */

export interface SessionRow {
  id: string;
  externalSessionId: string;
  toolSlug: string;
  agentId: string;
  userEmail: string;
  machineId: string;
  hostname: string;
  startedAt: string;
  endedAt: string | null;
}

export interface FindingRow {
  id: string;
  rule: string;
  severity: 'info' | 'warn' | 'high' | 'critical';
  status: string;
  title: string;
  machineId: string | null;
  agentId: string | null;
  ownerEmail: string | null;
  occurrenceCount: number;
  firstSeenAt: string;
  lastSeenAt: string;
  evidence: Record<string, unknown> | null;
}

export interface AgentRow {
  id: string;
  agentId: string;
  toolSlug: string;
  machineId: string;
  hostname: string;
  ownerEmail: string;
  sessionCount: number;
  actionCount: number;
}

export interface Agent360 {
  agent: AgentRow;
  reach: { mcpServers: string[]; hosts: string[]; machines: string[] };
  recentActions: { id: string; ts: string; toolName: string; toolClass: string; input: string | null }[];
}

export interface MachineRow {
  machineId: string;
  hostname: string;
  userEmail: string;
  intervalMinutes: number;
  lastCheckin: string | null;
  sourcesPresent: string[] | null;
  health: 'ok' | 'failing' | 'late' | 'silent';
}

export interface PostureMachine {
  machineId: string;
  credentials: number;
  worldReadable: number;
  agedOver30d: number;
  inlineMcpSecrets: number;
  remoteScriptHooks: number;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
}

export interface Projection {
  mode: string;
  total: number;
  byDecision: Record<string, number>;
  byClass: Record<string, Record<string, number>>;
}

export interface HoldRow {
  id: string;
  sourceKind: string;
  title: string;
  ownerEmail: string | null;
  status: string;
  expiresAt: string | null;
  context?: { toolClass?: string; toolName?: string; rule?: string; stepUp?: boolean };
}

export interface BrowseFilters {
  machine?: string;
  tool?: string;
  user?: string;
  /** Inclusive UTC day, YYYY-MM-DD. */
  from?: string;
  to?: string;
}

export interface IndicatorPivot {
  eventId?: string;
  sessionId?: string;
  agentId?: string;
  subAgentId?: string;
  toolSlug?: string;
  machineId?: string;
}

export interface IndicatorRow {
  id: string;
  type: 'domain' | 'url' | 'ipv4' | 'ipv6' | 'email' | 'hash';
  value: string;
  machineId: string;
  ownerEmail: string;
  count: number;
  firstSeenAt: string;
  lastSeenAt: string;
  samplePivots: IndicatorPivot[];
}

export interface IndicatorFilters {
  type?: string;
  machine?: string;
  value?: string;
  session?: string;
  agent?: string;
}

export interface CaseRow {
  id: string;
  title: string;
  description: string;
  status: 'open' | 'closed';
  ownerEmail: string;
  createdBy: string;
  scope: { sessionIds: string[] };
  sessionCount: number;
  eventCount: number;
  findingCount: number;
  indicatorCount: number;
  source: string;
  exportCount: number;
  lastExportedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface CaseSessionTree {
  sessionId: string;
  externalSessionId: string;
  toolSlug: string;
  agentId: string;
  userEmail: string;
  machineId: string;
  hostname: string;
  startedAt: string | null;
  endedAt: string | null;
  repoRemote: string | null;
  gitBranch: string | null;
  parentSessionId: string | null;
  sessionTreeId: string | null;
  subAgentId: string | null;
  tags: string[];
  actionCount: number;
}

export interface CaseFinding {
  id: string;
  rule: string;
  severity: string;
  status: string;
  title: string;
  machineId: string | null;
  agentId: string | null;
  ownerEmail: string | null;
  occurrenceCount: number;
  firstSeenAt: string | null;
  lastSeenAt: string | null;
  evidence: Record<string, unknown> | null;
}

export interface CaseDetail {
  case: CaseRow;
  sessionTree: CaseSessionTree[];
  findings: CaseFinding[];
  indicators: IndicatorRow[];
}

export interface CoverageSurface {
  agent: string;
  forensic: boolean;
  liveCapture: boolean;
  preAction: boolean;
  managed: boolean;
  enforcement: 'trust-gated' | 'none';
  os: string[];
  osVerification: Record<string, 'verified' | 'partial' | 'unverified'>;
  verification: 'verified' | 'unverified';
  labels: string[];
  hookAdapter?: string;
  adapters?: string[];
  pathBundles?: string[];
  deferred?: string[];
  unsupported?: string[];
  trustGates?: string[];
  notes?: string[];
}

export interface CoverageDiagnostic {
  kind: string;
  count: number;
  message?: string;
}

export interface MachineCoverageRow {
  agent: string;
  detected: boolean;
  sessions: number;
  events: number;
  lastObservedAt: string | null;
  hookInstalled: boolean;
  diagnostics: CoverageDiagnostic[];
  reportedAt: string;
}

export interface CoverageAgentFleet {
  detectedMachines: number;
  hookInstalledMachines: number;
  sessions: number;
  events: number;
  lastObservedAt: string | null;
  diagnostics: { machineId: string; hostname: string; kind: string; count: number; message?: string }[];
}

export interface CoverageMatrixResponse {
  registrySchemaVersion: number;
  notes: string[];
  summary: {
    surfaces: number; forensic: number; live: number; preAction: number; managed: number;
    verified: number; unverified: number; deferred: number; unsupported: number;
  };
  surfaces: CoverageSurface[];
  fleet: {
    machines: number;
    machinesReportingCoverage: number;
    agents: Record<string, CoverageAgentFleet>;
  };
  machines: {
    machineId: string;
    hostname: string;
    userEmail: string;
    intervalMinutes: number;
    lastCheckin: string | null;
    health: string;
    coverage: MachineCoverageRow[];
  }[];
}

export interface RuleBundleMeta {
  id: string;
  format: string;
  generation: number;
  createdAt: string;
  uploadedAt: string;
  uploadedBy: string;
  status: 'staged' | 'active' | 'superseded';
  ruleCount: number;
  enabledCount: number;
  enforceCount: number;
  digest: string;
  signature: string;
  note: string;
  rollbackOf: string | null;
  activatedAt: string | null;
  activatedBy: string | null;
}

export interface RuleCatalogResponse {
  active: RuleBundleMeta | null;
  activeRules: Record<string, unknown>[];
  bundles: RuleBundleMeta[];
  summary: {
    totalBundles: number;
    staged: number;
    activeGeneration: number | null;
    signingConfigured: boolean;
  };
}

export interface RuleDiff {
  added: string[];
  removed: string[];
  changed: { id: string; before: { version: string; severity: string; enabled: boolean; enforce: boolean }; after: { version: string; severity: string; enabled: boolean; enforce: boolean } }[];
  unchanged: number;
}

export interface RuleDryRunMatch {
  ruleId: string;
  ruleVersion: string;
  severity: string;
  enforce: boolean;
  eventId: string;
  eventIds: string[];
  sessionId: string;
  machineId: string;
  agentId: string;
  userEmail: string;
  ts: string;
  toolName: string;
  toolClass: string;
  eventType: string | null;
  targetHost: string | null;
  targetPath: string | null;
  inputPreview: string | null;
  sourcePath: string | null;
  sourceRecordIndex: number | null;
  label: 'false_positive' | 'true_positive' | null;
  note: string | null;
  reviewedBy: string | null;
  reviewedAt: string | null;
}

export interface RuleDryRunRuleSummary {
  ruleId: string;
  ruleVersion: string;
  severity: string;
  enforce: boolean;
  matches: number;
  sessions: number;
  falsePositive: number;
  truePositive: number;
  unreviewed: number;
}

export interface RuleDryRunResult {
  valid: boolean;
  bundleId?: string;
  sample: {
    eventsScanned: number;
    sessionsScanned: number;
    windowStart: string | null;
    windowEnd: string | null;
    sampleLimit: number;
    matchesTruncated: boolean;
    filters: Record<string, string | undefined>;
  };
  summary: {
    ruleCount: number;
    enabledCount: number;
    evaluatedCount: number;
    enforceCount: number;
    totalMatches: number;
    falsePositive: number;
    truePositive: number;
    unreviewed: number;
  };
  rules: RuleDryRunRuleSummary[];
  matches: RuleDryRunMatch[];
  enforcementProjection: { mode: string; enforceEnabledRules: number; enforceRuleMatches: number; note: string };
}

export interface RuleReview {
  ruleId: string;
  eventId: string;
  ruleVersion: string;
  sessionId: string;
  machineId: string;
  label: 'false_positive' | 'true_positive';
  note: string;
  reviewedBy: string;
  reviewedAt: string;
}

export interface RulePreview {
  valid: boolean;
  bundleId?: string;
  summary: { ruleCount: number; enabledCount: number; enforceCount: number; sequenceCount: number };
  diff: RuleDiff;
  matches: { ruleId: string; severity: string; enforce: boolean; matches: number; sessions: number; projectedEnforcementMatches: number }[];
  sample: { eventsEvaluated: number; sessionsEvaluated: number; windowStart: string | null; windowEnd: string | null };
  enforcementProjection: { mode: string; enforceEnabledRules: number; enforceRuleMatches: number; note: string };
}

export interface CaseEvent {
  id: string;
  sessionId: string;
  riskSignals?: string[] | null;
  ts: string;
  toolName: string;
  kind: string;
  toolClass: string;
  input: string | null;
  targetHost: string | null;
  targetPath: string | null;
  eventType: string | null;
  toolCallId: string | null;
  subAgentId: string | null;
  decision: string | null;
  exitCode: number | null;
  durationMs: number | null;
  sourcePath: string | null;
  sourceRecordIndex: number | null;
  sourceRecordSha256: string | null;
  userEmail: string;
  machineId: string;
  agentId: string;
}

export interface ActionRow {
  id: string;
  sessionId: string;
  ts: string;
  toolName: string;
  kind: string;
  toolClass: string;
  input: string | null;
  targetHost: string | null;
  agentId: string;
  riskSignals: string[] | null;
}

export interface ReviewRow {
  id: string;
  agentId: string;
  ownerEmail: string;
  periodStart: string;
  periodEnd: string;
  status: string;
  scopeSnapshot: { hosts?: string[]; mcpServers?: string[]; toolClasses?: string[] };
}

export interface DecoyRow {
  id: string;
  machineId: string;
  path: string;
  pattern: string;
  plantedAt: string;
  touchedAt: string | null;
  active: boolean;
}

export interface SpendRow {
  provider: string;
  day: string;
  model: string | null;
  lineItem: string | null;
  costUsd: number;
}

export interface ReconRow {
  provider: string;
  day: string;
  billedCostUsd: number;
  billedTokens: number;
  deviceTokens: number;
  coverage: number | null;
}

const TOKEN_KEY = 'aperture.token';

export function getToken(): string {
  return sessionStorage.getItem(TOKEN_KEY) ?? '';
}
export function setToken(t: string): void {
  sessionStorage.setItem(TOKEN_KEY, t);
}

async function get<T>(path: string): Promise<T> {
  const res = await fetch(path, { headers: { Authorization: `Bearer ${getToken()}` } });
  if (res.status === 401) throw new Error('unauthorized');
  if (!res.ok) throw new Error(`${path}: ${res.status}`);
  return (await res.json()) as T;
}

async function post<T>(path: string, body: unknown): Promise<T> {
  const res = await fetch(path, {
    method: 'POST',
    headers: { Authorization: `Bearer ${getToken()}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`${path}: ${res.status}`);
  return (await res.json()) as T;
}

export const api = {
  me: () => get<{ email: string; role: string }>('/api/v1/me'),
  stats: () => get<{ sessions: number; actions: number; machines: number }>('/api/v1/stats'),
  findings: (status?: string, severity?: string, after?: string, limit = 200) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (status) q.set('status', status);
    if (severity) q.set('severity', severity);
    if (after) q.set('after', after);
    return get<{ findings: FindingRow[]; nextCursor?: string }>(`/api/v1/findings?${q}`);
  },
  bulkFindings: (ids: string[], action: 'acknowledge' | 'resolve' | 'ignore' | 'reopen') =>
    post<{ ok: boolean; processed: number; failed: { id: string; error: string }[] }>('/api/v1/findings/bulk', { ids, action }),
  agents: () => get<{ agents: AgentRow[] }>('/api/v1/agents'),
  agent360: (id: string) => get<Agent360>(`/api/v1/agents/${id}`),
  machines: () => get<{ machines: MachineRow[] }>('/api/v1/machines/db'),
  posture: () => get<{ machines: PostureMachine[] }>('/api/v1/posture'),
  projection: () => get<Projection>('/api/v1/policy/projection'),
  holds: () => get<{ holds: HoldRow[] }>('/api/v1/holds?status=pending'),
  decideHold: (id: string, decision: 'approve' | 'deny') =>
    post<{ ok: boolean }>(`/api/v1/holds/${id}/decide`, { decision }),
  decideFinding: (id: string, action: 'acknowledge' | 'resolve' | 'ignore') =>
    post<{ ok: boolean }>(`/api/v1/findings/${id}/${action}`, {}),
  sessions: (limit = 200, after?: string, filters?: BrowseFilters) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (after) q.set('after', after);
    for (const [key, value] of Object.entries(filters ?? {})) if (value) q.set(key, value);
    return get<{ sessions: SessionRow[]; nextCursor?: string }>(`/api/v1/sessions?${q}`);
  },
  actions: (cls?: string, limit = 200, after?: string, sessionId?: string, filters?: BrowseFilters) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (cls) q.set('class', cls);
    if (after) q.set('after', after);
    if (sessionId) q.set('session', sessionId);
    for (const [key, value] of Object.entries(filters ?? {})) if (value) q.set(key, value);
    return get<{ actions: ActionRow[]; nextCursor?: string }>(`/api/v1/actions?${q}`);
  },
  indicators: (limit = 200, after?: string, filters?: IndicatorFilters) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (after) q.set('after', after);
    for (const [key, value] of Object.entries(filters ?? {})) if (value) q.set(key, value);
    return get<{ indicators: IndicatorRow[]; nextCursor?: string }>(`/api/v1/indicators?${q}`);
  },
  cases: (limit = 100, after?: string, status?: string) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (after) q.set('after', after);
    if (status) q.set('status', status);
    return get<{ cases: CaseRow[]; nextCursor?: string }>(`/api/v1/cases?${q}`);
  },
  createCase: (body: Record<string, unknown>) => post<{ case: CaseRow }>('/api/v1/cases', body),
  caseDetail: (id: string) => get<CaseDetail>(`/api/v1/cases/${encodeURIComponent(id)}`),
  caseEvents: (id: string, limit = 200, after?: string, session?: string, eventId?: string) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (after) q.set('after', after);
    if (session) q.set('session', session);
    if (eventId) q.set('eventId', eventId);
    return get<{ events: CaseEvent[]; nextCursor?: string }>(`/api/v1/cases/${encodeURIComponent(id)}/events?${q}`);
  },
  caseExportUrl: (id: string, format: 'json' | 'tar.gz') => `/api/v1/cases/${encodeURIComponent(id)}/export?format=${format}`,
  reviews: (status?: string) =>
    get<{ reviews: ReviewRow[] }>(`/api/v1/reviews${status ? `?status=${status}` : ''}`),
  attestReview: (id: string, decision: 'attest' | 'revoke') =>
    post<{ ok: boolean }>(`/api/v1/reviews/${id}/attest`, { decision }),
  decoys: () => get<{ decoys: DecoyRow[] }>('/api/v1/decoys'),
  spend: (days = 30) => get<{ byProvider: Record<string, number>; rows: SpendRow[] }>(`/api/v1/providers/spend?days=${days}`),
  reconciliation: (days = 7) => get<{ rows: ReconRow[] }>(`/api/v1/providers/reconciliation?days=${days}`),
  exportUrl: (dataset: string, format: 'csv' | 'json') => `/api/v1/export/${dataset}?format=${format}`,
  activityTrend: (days = 30) =>
    get<{ days: number; actions: { day: string; count: number }[]; newFindings: { day: string; count: number }[] }>(
      `/api/v1/trends/activity?days=${days}`,
    ),
  spendTrend: (days = 30) =>
    get<{ days: number; spend: { day: string; costUsd: number }[] }>(`/api/v1/trends/spend?days=${days}`),
  coverageAccounts: () =>
    get<{ accounts: { id: string; machineId: string; app: string; accountEmail: string; plan: string | null; lastSeenAt: string }[] }>('/api/v1/coverage/accounts'),
  coverageBrowser: () =>
    get<{ usage: { id: string; machineId: string; browser: string; domain: string; visits: number; firstDay: string; lastDay: string }[] }>('/api/v1/coverage/browser'),
  coverageAssistant: () =>
    get<{ usage: { id: string; machineId: string; bundleId: string; uses: number; firstDay: string; lastDay: string }[] }>('/api/v1/coverage/assistant'),
  coverageSupplyChain: () =>
    get<{
      skills: { id: string; machineId: string; tool: string; name: string; kind: string; contentHash: string | null; prevContentHash: string | null }[];
      hooks: { id: string; machineId: string; tool: string; event: string; contentHash: string | null; prevContentHash: string | null }[];
      mcp: { id: string; machineId: string; tool: string; name: string; transport: string; binaryPath: string | null; binaryHash: string | null; prevBinaryHash: string | null }[];
    }>('/api/v1/coverage/supply-chain'),
  coverageMatrix: () => get<CoverageMatrixResponse>('/api/v1/coverage/matrix'),
  rulesCatalog: () => get<RuleCatalogResponse>('/api/v1/rules/catalog'),
  validateRuleCatalog: (body: Record<string, unknown>) => post<{ valid: boolean; signatureValid?: boolean; summary?: Record<string, number>; diff?: RuleDiff }>('/api/v1/rules/catalog/validate', body),
  previewRuleCatalog: (body: Record<string, unknown>) => post<RulePreview>('/api/v1/rules/catalog/preview', body),
  dryRunRuleCatalog: (body: Record<string, unknown>) => post<RuleDryRunResult>('/api/v1/rules/catalog/dry-run', body),
  reviewRuleMatch: (body: Record<string, unknown>) => post<{ review: RuleReview }>('/api/v1/rules/catalog/reviews', body),
  uploadRuleCatalog: (body: Record<string, unknown>) => post<{ bundle: RuleBundleMeta }>('/api/v1/rules/catalog/bundles', body),
  rolloutRuleCatalog: (id: string) => post<{ bundle: RuleBundleMeta }>(`/api/v1/rules/catalog/bundles/${encodeURIComponent(id)}/rollout`, {}),
  rollbackRuleCatalog: (body: Record<string, unknown> = {}) => post<{ bundle: RuleBundleMeta; rolledBackTo: RuleBundleMeta }>('/api/v1/rules/catalog/rollback', body),
};
