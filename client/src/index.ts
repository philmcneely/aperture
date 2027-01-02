/**
 * @aperture/client — zero-dependency TypeScript SDK for the Aperture
 * API. Resolves server/token from arguments, env (APERTURE_SERVER_URL /
 * APERTURE_TOKEN), or ~/.aperture/config.json — same contract as the
 * sensor CLI.
 *
 * Route surface is checked against the committed OpenAPI snapshot by
 * `npm --prefix client run check:openapi`; adding an API operation
 * without an SDK method (or an explicit binary/machine exclusion) fails
 * CI.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export interface ApertureClientOptions {
  serverUrl?: string;
  token?: string;
}

interface FileConfig {
  remote?: { url?: string; token?: string };
}

type QueryValue = string | number | boolean | undefined;
type JsonRequest = Record<string, unknown>;

function fileConfig(): FileConfig {
  try {
    const home = process.env['HOME'] ?? process.env['USERPROFILE'] ?? '.';
    return JSON.parse(readFileSync(join(home, '.aperture', 'config.json'), 'utf8')) as FileConfig;
  } catch {
    return {};
  }
}

function query(path: string, values: JsonRequest): string {
  const qs = new URLSearchParams();
  for (const [key, raw] of Object.entries(values)) {
    if (raw === undefined) continue;
    const value = typeof raw === 'string' ? raw : String(raw);
    if (value !== '') qs.set(key, value);
  }
  return qs.size ? `${path}?${qs}` : path;
}

export class ApertureClient {
  private readonly base: string;
  private readonly token: string;

  constructor(opts: ApertureClientOptions = {}) {
    const fc = fileConfig();
    this.base = (opts.serverUrl ?? process.env['APERTURE_SERVER_URL'] ?? fc.remote?.url ?? '').replace(/\/$/, '');
    this.token = opts.token ?? process.env['APERTURE_TOKEN'] ?? fc.remote?.token ?? '';
    if (!this.base) throw new Error('ApertureClient: serverUrl required (arg, env, or ~/.aperture/config.json)');
  }

  private headers(json = false): Record<string, string> {
    return {
      Authorization: `Bearer ${this.token}`,
      ...(json ? { 'Content-Type': 'application/json' } : {}),
    };
  }

  private async get<T>(path: string): Promise<T> {
    const res = await fetch(this.base + path, { headers: this.headers() });
    if (!res.ok) throw new Error(`${path}: ${res.status} ${(await res.text()).slice(0, 200)}`);
    return (await res.json()) as T;
  }

  private async getText(path: string): Promise<string> {
    const res = await fetch(this.base + path, { headers: this.headers() });
    if (!res.ok) throw new Error(`${path}: ${res.status} ${(await res.text()).slice(0, 200)}`);
    return res.text();
  }

  private async getRaw(path: string): Promise<Uint8Array> {
    const res = await fetch(this.base + path, { headers: this.headers() });
    if (!res.ok) throw new Error(`${path}: ${res.status} ${(await res.text()).slice(0, 200)}`);
    return new Uint8Array(await res.arrayBuffer());
  }

  private async download(path: string): Promise<Uint8Array> {
    return this.getRaw(path);
  }

  private async post<T>(path: string, body: JsonRequest = {}): Promise<T> {
    const res = await fetch(this.base + path, {
      method: 'POST', headers: this.headers(true), body: JSON.stringify(body),
    });
    if (!res.ok) throw new Error(`${path}: ${res.status} ${(await res.text()).slice(0, 200)}`);
    return (await res.json()) as T;
  }

  // ── meta / identity ────────────────────────────────────────────────
  health(): Promise<{ ok: boolean; persistence: string }> { return this.get('/healthz'); }
  ready(): Promise<{ ready: boolean; persistence: string }> { return this.get('/readyz'); }
  openapi(): Promise<unknown> { return this.get('/api/openapi.json'); }
  me(): Promise<unknown> { return this.get('/api/v1/me'); }
  stats(): Promise<{ sessions: number; actions: number; machines: number }> { return this.get('/api/v1/stats'); }
  agents(): Promise<{ agents: unknown[] }> { return this.get('/api/v1/agents'); }
  agent360(id: string): Promise<unknown> {
    return this.get(`/api/v1/agents/${encodeURIComponent(id)}`);
  }
  rebuildGraph(): Promise<unknown> { return this.post('/api/v1/graph/rebuild'); }
  machines(): Promise<{ machines: unknown[] }> { return this.get('/api/v1/machines/db'); }
  machineHealthMemory(): Promise<{ machines: unknown[] }> { return this.get('/api/v1/machines'); }

  // ── browsers / findings ────────────────────────────────────────────
  sessions(opts: { machine?: string; tool?: string; user?: string; from?: string; to?: string; limit?: number; after?: string } = {}): Promise<{ sessions: unknown[]; nextCursor?: string }> {
    return this.get(query('/api/v1/sessions', { ...opts }));
  }
  actions(opts: { machine?: string; class?: string; session?: string; tool?: string; user?: string; from?: string; to?: string; limit?: number; after?: string } = {}): Promise<{ actions: unknown[]; nextCursor?: string }> {
    return this.get(query('/api/v1/actions', { ...opts }));
  }
  indicators(opts: { type?: string; machine?: string; value?: string; session?: string; agent?: string; user?: string; from?: string; to?: string; limit?: number; after?: string } = {}): Promise<{ indicators: unknown[]; nextCursor?: string }> {
    return this.get(query('/api/v1/indicators', { ...opts }));
  }
  cases(opts: { status?: string; user?: string; limit?: number; after?: string } = {}): Promise<{ cases: unknown[]; nextCursor?: string }> {
    return this.get(query('/api/v1/cases', { ...opts }));
  }
  createCase(body: JsonRequest): Promise<unknown> { return this.post('/api/v1/cases', body); }
  importCase(body: JsonRequest): Promise<unknown> { return this.post('/api/v1/cases/import', body); }
  caseDetail(caseId: string): Promise<unknown> {
    return this.get(`/api/v1/cases/${encodeURIComponent(caseId)}`);
  }
  caseEvents(caseId: string, opts: { session?: string; eventId?: string; limit?: number; after?: string } = {}): Promise<{ events: unknown[]; nextCursor?: string }> {
    return this.get(query(`/api/v1/cases/${encodeURIComponent(caseId)}/events`, { ...opts }));
  }
  exportCase(caseId: string, format: 'json' | 'tar.gz' = 'json'): Promise<unknown> {
    return format === 'tar.gz'
      ? this.getRaw(`/api/v1/cases/${encodeURIComponent(caseId)}/export?format=tar.gz`)
      : this.get(`/api/v1/cases/${encodeURIComponent(caseId)}/export?format=json`);
  }
  findings(opts: { status?: string; severity?: string; machine?: string; limit?: number; after?: string } = {}): Promise<{ findings: unknown[]; nextCursor?: string }> {
    return this.get(query('/api/v1/findings', { ...opts }));
  }
  decideFinding(id: string, action: 'acknowledge' | 'resolve' | 'ignore' | 'reopen'): Promise<unknown> {
    return this.post(`/api/v1/findings/${encodeURIComponent(id)}/${encodeURIComponent(action)}`);
  }
  bulkFindings(ids: string[], action: 'acknowledge' | 'resolve' | 'ignore' | 'reopen'): Promise<unknown> {
    return this.post('/api/v1/findings/bulk', { ids, action });
  }

  // ── governance / audit ─────────────────────────────────────────────
  holds(status = 'pending'): Promise<{ holds: unknown[] }> {
    return this.get(query('/api/v1/holds', { status }));
  }
  refreshHolds(): Promise<unknown> { return this.post('/api/v1/holds/refresh'); }
  decideHold(id: string, decision: 'approve' | 'deny'): Promise<unknown> {
    return this.post(`/api/v1/holds/${encodeURIComponent(id)}/decide`, { decision });
  }
  decoys(): Promise<unknown> { return this.get('/api/v1/decoys'); }
  mintDecoy(machineId: string, path: string): Promise<unknown> {
    return this.post('/api/v1/decoys', { machineId, path });
  }
  reportDecoyTouch(fingerprint: string, machineId: string, path = ''): Promise<unknown> {
    return this.post('/api/v1/decoys/check', { fingerprint, machineId, path });
  }
  reviews(status?: string): Promise<unknown> { return this.get(query('/api/v1/reviews', { status })); }
  openReviewCycle(days = 30): Promise<unknown> { return this.post('/api/v1/reviews/open', { days }); }
  attestReview(id: string, decision: 'attest' | 'revoke'): Promise<unknown> {
    return this.post(`/api/v1/reviews/${encodeURIComponent(id)}/attest`, { decision });
  }
  auditLog(opts: { limit?: number; after?: string } = {}): Promise<unknown> {
    return this.get(query('/api/v1/audit', { ...opts }));
  }
  verifyAudit(): Promise<unknown> { return this.get('/api/v1/audit/verify'); }
  auditCheckpoint(): Promise<unknown> { return this.get('/api/v1/audit/checkpoint'); }
  checkpointAudit(): Promise<unknown> { return this.post('/api/v1/audit/checkpoint'); }
  exportAudit(): Promise<unknown> { return this.get('/api/v1/audit/export'); }
  auditAnchors(): Promise<unknown> { return this.get('/api/v1/audit/anchors'); }
  runAuditAnchors(): Promise<unknown> { return this.post('/api/v1/audit/anchors/run'); }

  // ── capture / enforcement ──────────────────────────────────────────
  captureLedger(): Promise<unknown> { return this.get('/api/v1/capture'); }
  downloadCapture(id: string): Promise<Uint8Array> {
    return this.download(`/api/v1/capture/${encodeURIComponent(id)}`);
  }
  policyBundle(machine?: string): Promise<unknown> {
    return this.get(query('/api/v1/enforce/policy', { machine }));
  }
  cedarPolicy(): Promise<string> { return this.getText('/api/v1/enforce/policy/cedar'); }
  revocations(): Promise<unknown> { return this.get('/api/v1/enforce/revocations'); }
  revoke(agentId: string, machineId?: string, reason?: string): Promise<unknown> {
    return this.post('/api/v1/enforce/revoke', { agentId, machineId, reason });
  }
  liftRevocation(id: string): Promise<unknown> { return this.post('/api/v1/enforce/lift', { id }); }
  reportDecisions(machineId: string, decisions: JsonRequest[]): Promise<unknown> {
    return this.post('/api/v1/enforce/decisions', { machineId, decisions });
  }
  capabilities(): Promise<unknown> { return this.get('/api/v1/enforce/capabilities'); }
  mintCapability(opts: JsonRequest): Promise<unknown> {
    return this.post('/api/v1/enforce/capabilities', opts);
  }
  revokeCapability(id: string): Promise<unknown> {
    return this.post(`/api/v1/enforce/capabilities/${encodeURIComponent(id)}/revoke`);
  }
  projection(): Promise<unknown> { return this.get('/api/v1/policy/projection'); }
  posture(): Promise<unknown> { return this.get('/api/v1/posture'); }

  // ── billing / coverage / exports / maintenance ─────────────────────
  syncProviders(): Promise<unknown> { return this.post('/api/v1/providers/sync'); }
  spend(days = 30): Promise<unknown> { return this.get(query('/api/v1/providers/spend', { days })); }
  providerSyncs(): Promise<unknown> { return this.get('/api/v1/providers/syncs'); }
  reconciliation(days = 7): Promise<unknown> {
    return this.get(query('/api/v1/providers/reconciliation', { days }));
  }
  coverageAccounts(): Promise<unknown> { return this.get('/api/v1/coverage/accounts'); }
  coverageBrowser(): Promise<unknown> { return this.get('/api/v1/coverage/browser'); }
  coverageAssistant(): Promise<unknown> { return this.get('/api/v1/coverage/assistant'); }
  coverageSupplyChain(): Promise<unknown> { return this.get('/api/v1/coverage/supply-chain'); }
  coverageMatrix(): Promise<unknown> { return this.get('/api/v1/coverage/matrix'); }
  ruleCatalog(): Promise<unknown> { return this.get('/api/v1/rules/catalog'); }
  ruleCatalogBundle(): Promise<unknown> { return this.get('/api/v1/rules/catalog/bundle'); }
  ruleCatalogBundleDetail(id: string): Promise<unknown> {
    return this.get(`/api/v1/rules/catalog/bundles/${encodeURIComponent(id)}`);
  }
  validateRuleCatalog(body: JsonRequest): Promise<unknown> { return this.post('/api/v1/rules/catalog/validate', body); }
  previewRuleCatalog(body: JsonRequest): Promise<unknown> { return this.post('/api/v1/rules/catalog/preview', body); }
  dryRunRuleCatalog(body: JsonRequest): Promise<unknown> { return this.post('/api/v1/rules/catalog/dry-run', body); }
  ruleReviews(opts: { ruleId?: string; label?: string; limit?: number } = {}): Promise<unknown> {
    return this.get(query('/api/v1/rules/catalog/reviews', { ...opts }));
  }
  reviewRuleMatch(body: JsonRequest): Promise<unknown> { return this.post('/api/v1/rules/catalog/reviews', body); }
  uploadRuleCatalog(body: JsonRequest): Promise<unknown> { return this.post('/api/v1/rules/catalog/bundles', body); }
  rolloutRuleCatalog(id: string): Promise<unknown> {
    return this.post(`/api/v1/rules/catalog/bundles/${encodeURIComponent(id)}/rollout`);
  }
  rollbackRuleCatalog(body: JsonRequest = {}): Promise<unknown> { return this.post('/api/v1/rules/catalog/rollback', body); }
  activityTrend(days = 30): Promise<unknown> { return this.get(query('/api/v1/trends/activity', { days })); }
  spendTrend(days = 30): Promise<unknown> { return this.get(query('/api/v1/trends/spend', { days })); }
  datasets(): Promise<unknown> { return this.get('/api/v1/export'); }
  exportDataset(dataset: string, format: 'json' | 'csv' = 'json'): Promise<unknown> {
    return format === 'csv'
      ? this.getText(`/api/v1/export/${encodeURIComponent(dataset)}?format=csv`)
      : this.get(`/api/v1/export/${encodeURIComponent(dataset)}?format=json`);
  }
  runRetention(): Promise<unknown> { return this.post('/api/v1/retention/run'); }

  // ── user/token administration (human admin) ────────────────────────
  users(): Promise<unknown> { return this.get('/api/v1/users'); }
  createUser(email: string, role: string): Promise<unknown> {
    return this.post('/api/v1/users', { email, role });
  }
  mintUserToken(email: string): Promise<unknown> {
    return this.post(`/api/v1/users/${encodeURIComponent(email)}/token`);
  }
  tokens(): Promise<unknown> { return this.get('/api/v1/tokens'); }
  revokeToken(id: string): Promise<unknown> {
    return this.post(`/api/v1/tokens/${encodeURIComponent(id)}/revoke`);
  }
}

// QueryValue is intentionally exported for consumers building pagination
// helpers without importing implementation internals.
export type { QueryValue };
