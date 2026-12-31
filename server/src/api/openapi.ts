/**
 * OpenAPI 3.1 description of the Aperture API — machine-readable
 * contract served at GET /api/openapi.json (plan §8). Hand-maintained
 * from the route surface; the Zod schemas remain the runtime source of
 * truth, this is the published contract for SDK generation.
 */

const bearer = [{ bearerAuth: [] as string[] }];

function op(
  summary: string,
  tag: string,
  extra: Record<string, unknown> = {},
  throttled = true,
): Record<string, unknown> {
  const responses: Record<string, unknown> = {
    '200': { description: 'OK' },
    '401': { description: 'Unauthorized' },
    '403': { description: 'Forbidden' },
  };
  if (throttled) {
    responses['429'] = { $ref: '#/components/responses/AuthenticationThrottled' };
  }
  return { summary, tags: [tag], security: bearer, responses, ...extra };
}

export function openapiSpec(): Record<string, unknown> {
  return {
    openapi: '3.1.0',
    info: {
      title: 'Aperture API',
      version: '0.6.0',
      description: 'Agentic security observability — PQC-only sensor ingest, findings, governance, enforcement. Bearer auth: sensor tokens (machine) or user tokens (role-scoped). Authentication failures consume shared client-IP and credential-fingerprint buckets and may return 429 with Retry-After; valid credentials are never throttled.',
      license: { name: 'BSD-3-Clause' },
    },
    components: {
      securitySchemes: { bearerAuth: { type: 'http', scheme: 'bearer' } },
      responses: {
        AuthenticationThrottled: {
          description: 'Too many authentication failures',
          headers: { 'Retry-After': { description: 'Seconds until another attempt is allowed', schema: { type: 'integer', minimum: 1 } } },
        },
      },
    },
    paths: {
      '/healthz': { get: { summary: 'Liveness + persistence mode', tags: ['meta'], responses: { '200': { description: 'OK' } } } },
      '/readyz': { get: { summary: 'Readiness + database connectivity', tags: ['meta'], responses: { '200': { description: 'Ready' }, '503': { description: 'Not ready' } } } },
      '/api/v1/ingest/batch': { post: op('Upload a sealed ingest batch (seal-v1 body; action/turn caps enforced)', 'ingest', { requestBody: { content: { 'application/octet-stream': {} } } }, false) },
      '/api/v1/collector/checkin': { post: op('Sensor health checkin', 'ingest', {}, false) },
      '/api/v1/stats': { get: op('Fleet counters', 'read') },
      '/api/v1/sessions': { get: op('Sessions (filters: machine, tool, user, from/to; keyset ?limit&after; source-reported lineage)', 'read') },
      '/api/v1/actions': { get: op('Normalized action trail with correlation/outcome/provenance (filters: machine, class, session, tool, user, from/to; keyset ?limit&after)', 'read') },
      '/api/v1/indicators': { get: op('Derived normalized/defanged indicators with sample pivots (filters: type, machine, value, session, agent, user, from/to; keyset ?limit&after; viewers own rows)', 'read') },
      '/api/v1/cases': {
        get: op('Investigation cases (filters: status, user; keyset ?limit&after; viewers own rows)', 'cases'),
        post: op('Create scoped investigation case from server records (human analyst+; 200-session cap)', 'cases'),
      },
      '/api/v1/cases/import': { post: op('Import a signed metadata-only portable case bundle (human analyst+; verifies SHA-512 + ML-DSA-65 trust key)', 'cases') },
      '/api/v1/cases/{caseId}': { get: op('Case investigation view: session tree, findings, indicators (viewer-scoped)', 'cases') },
      '/api/v1/cases/{caseId}/events': { get: op('Case action timeline with request/result/permission/evidence fields (keyset ?limit&after&session)', 'cases') },
      '/api/v1/cases/{caseId}/export': { get: op('Signed portable case bundle export (format=json|tar.gz; ML-DSA-65 via audit/policy key hierarchy; metadata only)', 'cases') },
      '/api/v1/machines': { get: op('Machine health (in-memory plane)', 'read') },
      '/api/v1/machines/db': { get: op('Machine health (durable)', 'read') },
      '/api/v1/findings': { get: op('Findings (filters: status, severity, machine, user; keyset ?limit&after; viewers own rows)', 'findings') },
      '/api/v1/findings/{id}/{action}': { post: op('Finding lifecycle: acknowledge|resolve|ignore|reopen (human analyst+)', 'findings') },
      '/api/v1/findings/bulk': { post: op('Bulk finding lifecycle for 1–100 ids (human analyst+)', 'findings') },
      '/api/v1/agents': { get: op('Agent identities', 'identity') },
      '/api/v1/agents/{id}': { get: op('Agent 360: reach + recent actions', 'identity') },
      '/api/v1/graph/rebuild': { post: op('Rebuild identity graph + detections (human analyst+)', 'identity') },
      '/api/v1/audit': { get: op('Audit log (human analyst+; keyset ?limit&after)', 'governance') },
      '/api/v1/audit/verify': { get: op('Recompute the hash-chained audit log (analyst+)', 'governance') },
      '/api/v1/audit/checkpoint': {
        get: op('Latest ML-DSA-65 audit checkpoint + signature validity (analyst+)', 'governance'),
        post: op('Sign the current audit chain head (human admin)', 'governance'),
      },
      '/api/v1/audit/export': { get: op('Full audit chain + checkpoints + anchor receipts for offline verification (analyst+)', 'governance') },
      '/api/v1/audit/anchors': { get: op('External audit anchor sink status and recent delivery receipts (analyst+)', 'governance') },
      '/api/v1/audit/anchors/run': { post: op('Create an audit checkpoint and run external anchoring now (human admin; 503 when unconfigured)', 'governance') },
      '/api/v1/trends/activity': { get: op('Daily action volume + new findings (sparklines)', 'read') },
      '/api/v1/trends/spend': { get: op('Daily billed spend (provider plane only)', 'read') },
      '/api/v1/otlp/v1/logs': { post: op('OTLP/JSON logs ingest: bounded runtime actor telemetry → identity graph, lineage, findings (sensor/admin)', 'ingest') },
      '/api/v1/coverage/accounts': { get: op('App signed-in accounts (analyst+)', 'read') },
      '/api/v1/coverage/browser': { get: op('Browser AI-chat usage metadata (analyst+)', 'read') },
      '/api/v1/coverage/assistant': { get: op('macOS assistant usage metadata (analyst+)', 'read') },
      '/api/v1/coverage/supply-chain': { get: op('Skill/hook/MCP fingerprints with drift (analyst+)', 'read') },
      '/api/v1/coverage/matrix': { get: op('Generated endpoint coverage registry merged with per-machine checkin telemetry (analyst+)', 'read') },
      '/api/v1/rules/catalog': { get: op('Rule catalog generation history + active bundle metadata (human analyst+)', 'rules') },
      '/api/v1/rules/catalog/bundle': { get: op('Active ML-DSA-65 signed rule bundle for sensor fetch (sensor or analyst+)', 'rules') },
      '/api/v1/rules/catalog/validate': { post: op('Validate rule IR or a signed rule bundle without persisting (human analyst+)', 'rules') },
      '/api/v1/rules/catalog/preview': { post: op('Observe-only historical impact preview and enforcement projection for rules/staged bundle (human analyst+)', 'rules') },
      '/api/v1/rules/catalog/dry-run': { post: op('Observe-only historical dry-run over filtered events with redacted match metadata + false-positive review summaries (human analyst+)', 'rules') },
      '/api/v1/rules/catalog/reviews': {
        get: op('Rule dry-run review labels (filters ruleId, label; human analyst+)', 'rules'),
        post: op('Label a dry-run match false_positive|true_positive (human analyst+; audit-logged)', 'rules'),
      },
      '/api/v1/rules/catalog/bundles': { post: op('Upload/validate signed (or server-signed) rule bundle as staged generation (human admin)', 'rules') },
      '/api/v1/rules/catalog/bundles/{id}': { get: op('Rule bundle metadata and canonical rules (human analyst+)', 'rules') },
      '/api/v1/rules/catalog/bundles/{id}/rollout': { post: op('Activate a staged rule bundle generation (human admin; audit-logged)', 'rules') },
      '/api/v1/rules/catalog/rollback': { post: op('Create a higher-generation signed bundle from a previous generation and activate it (human admin; audit-logged)', 'rules') },
      '/api/v1/holds': { get: op('Approval holds (filter: status; viewers own rows)', 'governance') },
      '/api/v1/holds/refresh': { post: op('Create holds from critical findings + would_block (human analyst+)', 'governance') },
      '/api/v1/holds/{id}/decide': { post: op('Approve/deny a hold (human analyst+; approve grants a time-boxed exception)', 'governance') },
      '/api/v1/decoys': { get: op('Decoy inventory (fingerprints never listed)', 'governance'), post: op('Mint a decoy (human admin; value shown once)', 'governance') },
      '/api/v1/decoys/check': { post: op('Report a canary fingerprint match', 'governance') },
      '/api/v1/reviews': { get: op('Access reviews (viewers: own only)', 'governance') },
      '/api/v1/reviews/open': { post: op('Open a review cycle (human admin)', 'governance') },
      '/api/v1/reviews/{id}/attest': { post: op('Attest/revoke a review (owner or human admin)', 'governance') },
      '/api/v1/capture': { get: op('Capture ledger (owner-scoped for viewers; locators never listed)', 'capture'), post: op('Upload a sealed capture blob (seal-v1 only)', 'capture') },
      '/api/v1/capture/{id}': { get: op('Retrieve + unseal (owner/human admin; vault seed required; audit-logged)', 'capture') },
      '/api/v1/enforce/policy': { get: op('Sensor policy bundle: class rules, host egress rules, revocations, grants — ML-DSA-65 signed when key configured', 'enforcement') },
      '/api/v1/enforce/policy/cedar': { get: op('Policy bundle rendered as Cedar for external L7 enforcement points (analyst+)', 'enforcement') },
      '/api/v1/enforce/revocations': { get: op('Active revocations (human analyst+)', 'enforcement') },
      '/api/v1/enforce/revoke': { post: op('Revoke an agent or * for global halt (human admin)', 'enforcement') },
      '/api/v1/enforce/lift': { post: op('Lift a revocation (human admin)', 'enforcement') },
      '/api/v1/enforce/decisions': { post: op('Sensor decision reports (metadata only) — live holds become STEP_UP approval requests', 'enforcement') },
      '/api/v1/enforce/capabilities': {
        get: op('Session capabilities (analyst+)', 'enforcement'),
        post: op('Mint a signed session capability — ML-DSA-65 scoped authority (human admin)', 'enforcement'),
      },
      '/api/v1/enforce/capabilities/{id}/revoke': { post: op('Revoke a session capability (human admin; blocks the next call)', 'enforcement') },
      '/api/v1/policy/projection': { get: op('Observe-mode projection report', 'policy') },
      '/api/v1/posture': { get: op('Credential posture: machine grades + credential rows', 'posture') },
      '/api/v1/providers/sync': { post: op('Trigger billing sync (human admin)', 'billing') },
      '/api/v1/providers/spend': { get: op('Billed spend (separate plane from device estimates; analyst/admin)', 'billing') },
      '/api/v1/providers/syncs': { get: op('Sync run history (human analyst+)', 'billing') },
      '/api/v1/providers/reconciliation': { get: op('Billed vs device coverage (compare, never sum)', 'billing') },
      '/api/v1/export': { get: op('List export datasets', 'export') },
      '/api/v1/export/{dataset}': { get: op('Export a dataset (format=csv|json; viewers row-scoped)', 'export') },
      '/api/v1/retention/run': { post: op('Run bounded batched retention prune of actions/turns/decisions/indicators/batch ledger (human admin; audit-logged)', 'maintenance') },
      '/auth/local-login': {
        post: {
          summary: 'Browser token login (POST form; HttpOnly cookie)',
          tags: ['auth'],
          requestBody: {
            required: true,
            content: {
              'application/x-www-form-urlencoded': {
                schema: {
                  type: 'object',
                  required: ['token'],
                  properties: { token: { type: 'string', format: 'password' } },
                },
              },
            },
          },
          responses: {
            '303': { description: 'Signed in; See Other to /' },
            '401': { description: 'Token rejected' },
            '429': { $ref: '#/components/responses/AuthenticationThrottled' },
          },
        },
      },
      '/api/v1/me': { get: op('Current principal', 'auth') },
      '/api/v1/users': { get: op('List users (human admin)', 'auth'), post: op('Create user (human admin)', 'auth') },
      '/api/v1/users/{email}/token': { post: op('Mint a user token (human admin; shown once)', 'auth') },
      '/api/v1/tokens': { get: op('List token metadata (human admin; hashes never listed)', 'auth') },
      '/api/v1/tokens/{id}/revoke': { post: op('Revoke a token (human admin)', 'auth') },
      '/auth/oidc/login': { get: { summary: 'Start OIDC sign-in (when configured)', tags: ['auth'], responses: { '302': { description: 'Redirect to IdP' } } } },
      '/auth/oidc/callback': { get: { summary: 'OIDC callback (state+nonce verified)', tags: ['auth'], responses: { '302': { description: 'Redirect to /app with token fragment' } } } },
    },
  };
}
