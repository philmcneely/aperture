/**
 * Cedar export (plan I): rendering semantics + RBAC. Pure-render tests
 * need no DB; the endpoint test uses the shared disposable Postgres.
 */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { renderCedarBundle } from '../src/policy/cedar.js';
import type { SignableBundle } from '../src/policy/signing.js';
import { enforceRoutes } from '../src/api/enforce.js';

function bundle(overrides: Partial<SignableBundle> = {}): SignableBundle {
  return {
    mode: 'enforce',
    classDecisions: { read: 'allow', write: 'allow', destructive: 'hold', sensitive: 'hold', dangerous: 'block' },
    hostDecisions: {},
    trifectaEscalation: true,
    revokedAgents: [],
    globalHalt: false,
    grants: [],
    ttlSeconds: 60,
    issuedAt: '2026-12-14T12:00:00Z',
    ...overrides,
  };
}

describe('cedar rendering', () => {
  it('class rules map to permit/forbid; holds forbid with STEP_UP note', () => {
    const out = renderCedarBundle(bundle());
    expect(out).toContain('permit (principal, action == Aperture::Action::"tool.read", resource);');
    expect(out).toContain('forbid (principal, action == Aperture::Action::"tool.dangerous", resource);');
    expect(out).toContain('hold → human approval required');
    // Deterministic: same input, same bytes.
    expect(renderCedarBundle(bundle())).toBe(out);
  });

  it('global halt forbids everything and short-circuits', () => {
    const out = renderCedarBundle(bundle({ globalHalt: true }));
    expect(out).toContain('forbid (principal, action, resource);');
    expect(out).not.toMatch(/^permit/m);
  });

  it('revoked agents forbid the principal', () => {
    const out = renderCedarBundle(bundle({ revokedAgents: ['rogue:agent'] }));
    expect(out).toContain('forbid (principal == Aperture::Agent::"rogue:agent", action, resource);');
  });

  it('host rules: exact and wildcard; unmatched not permitted', () => {
    const out = renderCedarBundle(bundle({ hostDecisions: { 'paste.rs': 'block', '*.corp.example.com': 'allow' } }));
    expect(out).toContain('forbid (principal, action == Aperture::Action::"network.egress", resource == Aperture::Resource::"paste.rs");');
    expect(out).toContain('permit (principal, action == Aperture::Action::"network.egress", resource like "*.corp.example.com");');
    expect(out).toContain('unmatched hosts are NOT permitted');
  });

  it('grants render as time-boxed scoped permits', () => {
    const out = renderCedarBundle(bundle({
      grants: [{ agentId: 'a:1', toolClass: 'destructive', expiresAt: '2026-12-14T16:00:00Z' }],
    }));
    expect(out).toContain('permit (principal == Aperture::Agent::"a:1",');
    expect(out).toContain('context.now < "2026-12-14T16:00:00Z"');
  });

  it('capabilities narrow via negated forbids (forbid-wins safe)', () => {
    const out = renderCedarBundle(bundle({
      capabilities: [{
        agentId: 'a:1', sessionId: 's-1', classes: ['read', 'write'], hosts: ['*.corp.example.com'],
        issuedAt: '2026-12-14T12:00:00Z', expiresAt: '2026-12-14T13:00:00Z', signature: 'sig',
      }],
    }));
    // Out-of-scope class forbidden in-session…
    expect(out).toContain('!(["tool.read", "tool.write"].contains(action.id))');
    // …out-of-scope egress forbidden…
    expect(out).toContain('!((resource.id like "*.corp.example.com"))');
    // …expired session loses all authority.
    expect(out).toContain('context.now >= "2026-12-14T13:00:00Z"');
    // No blanket unconditional session forbid (would kill in-scope calls).
    expect(out).not.toMatch(/forbid \(principal == Aperture::Agent::"a:1", action, resource\)\nwhen \{ context\.session_id == "s-1" \};/);
  });

  it('escapes quotes in identifiers', () => {
    const out = renderCedarBundle(bundle({ revokedAgents: ['a"b'] }));
    expect(out).toContain('Aperture::Agent::"a\\"b"');
  });
});

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('cedar endpoint', () => {
  let db: Db;
  let close: () => Promise<void>;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
  }, 30_000);

  afterAll(async () => { await close?.(); });

  it('analyst+ only; text/plain cedar output', async () => {
    const app = enforceRoutes({
      db,
      authenticate: async (h) => {
        if (h === 'Bearer analyst') return { userId: 'b', email: 'b@example.com', role: 'analyst' as const };
        if (h === 'Bearer viewer') return { userId: 'v', email: 'v@example.com', role: 'viewer' as const };
        if (h === 'Bearer sensor') return { userId: 's', email: 'sensor@machine', role: 'admin' as const, kind: 'sensor' as const };
        return null;
      },
      hostDecisions: { 'paste.rs': 'block' },
    });
    expect((await app.request('/api/v1/enforce/policy/cedar', { headers: { Authorization: 'Bearer viewer' } })).status).toBe(403);
    expect((await app.request('/api/v1/enforce/policy/cedar', { headers: { Authorization: 'Bearer sensor' } })).status).toBe(403);
    const res = await app.request('/api/v1/enforce/policy/cedar', { headers: { Authorization: 'Bearer analyst' } });
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/plain');
    const body = await res.text();
    expect(body).toContain('Aperture policy export');
    expect(body).toContain('paste.rs');
  }, 30_000);
});
