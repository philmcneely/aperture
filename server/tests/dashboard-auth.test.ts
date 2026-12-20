/**
 * Live-assessment regression tests: the two auth gaps found by the
 * localhost security probe (unauthenticated read APIs + open dashboard).
 */
import { describe, expect, it } from 'vitest';
import { dashboardRoutes } from '../src/dashboard/dashboard.js';
import { FailureLimiter, authenticateWithLimit } from '../src/auth/ratelimit.js';
import type { Db } from '../src/db/client.js';

// The dashboard gate is testable without a DB: unauthenticated requests
// must be rejected before any query runs.
describe('dashboard auth gate', () => {
  const fakeDb = {} as Db;
  const app = dashboardRoutes(fakeDb, async (bearer) =>
    bearer === 'good' ? { userId: 'u', email: 'u@example.com', role: 'admin' } : null,
  );

  it('rejects unauthenticated page requests with a sign-in form', async () => {
    for (const path of ['/', '/findings', '/indicators', '/agents', '/machines', '/posture', '/policy', '/governance']) {
      const res = await app.request(path);
      expect(res.status).toBe(401);
      expect(await res.text()).toContain('Enter an API token');
    }
  });

  it('rejects a bad token', async () => {
    const res = await app.request('/?token=bad');
    expect(res.status).toBe(401);
  });

  it('refuses query-string credentials and authenticates via throttled POST login', async () => {
    expect((await app.request('/?token=good')).status).toBe(401);
    const bad = await app.request('/auth/local-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'token=bad',
    });
    expect(bad.status).toBe(401);
    expect(bad.headers.get('Set-Cookie')).toBeNull();
    expect(await bad.text()).toContain('method="post"');

    const secureApp = dashboardRoutes(fakeDb, async (bearer) =>
      bearer === 'good' ? { userId: 'u', email: 'u@example.com', role: 'admin' } : null,
    { secureCookie: true });
    const good = await secureApp.request('/auth/local-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'token=good',
    });
    expect(good.status).toBe(303);
    expect(good.headers.get('Set-Cookie')).toContain('HttpOnly');
    expect(good.headers.get('Set-Cookie')).toContain('SameSite=Strict');
    expect(good.headers.get('Set-Cookie')).toContain('Secure');
  });

  it('throttles the browser login endpoint too', async () => {
    const loginApp = dashboardRoutes(fakeDb, async () => null);
    let last;
    for (let i = 0; i < 12; i++) {
      last = await loginApp.request('/auth/local-login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'token=bad',
      });
    }
    expect(last?.status).toBe(429);
    expect(last?.headers.get('Retry-After')).toBeTruthy();
  });

  it('shares failure state with API authentication through the injected limiter', async () => {
    const limiter = new FailureLimiter(1, 60_000);
    const loginApp = dashboardRoutes(fakeDb, async () => null, { failureLimiter: limiter });
    expect(await authenticateWithLimit('bad', 'local', async () => false, limiter)).toEqual({ kind: 'deny' });
    const blocked = await loginApp.request('/auth/local-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'token=bad',
    });
    expect(blocked.status).toBe(429);
    expect(blocked.headers.get('Retry-After')).toBeTruthy();
  });

  it('allows valid browser login even when the client bucket is full', async () => {
    const limiter = new FailureLimiter(1, 60_000);
    await limiter.recordFailures(['client:local']);
    const loginApp = dashboardRoutes(fakeDb, async (bearer) =>
      bearer === 'good' ? { userId: 'u', email: 'u@example.com', role: 'admin' } : null,
    { failureLimiter: limiter });
    const blocked = await loginApp.request('/auth/local-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'token=bad',
    });
    expect(blocked.status).toBe(429);
    const good = await loginApp.request('/auth/local-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'token=good',
    });
    expect(good.status).toBe(303);
    expect(good.headers.get('Set-Cookie')).toContain('HttpOnly');
  });

  it('uses trusted forwarding headers for browser login buckets only when explicitly enabled', async () => {
    const limiter = new FailureLimiter(1, 60_000);
    const loginApp = dashboardRoutes(fakeDb, async () => null, { trustProxy: true, failureLimiter: limiter });
    const attempt = (ip: string) => loginApp.request('/auth/local-login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Forwarded-For': ip,
      },
      body: `token=bad-${ip}`,
    });
    expect((await attempt('198.51.100.10')).status).toBe(401);
    expect((await attempt('198.51.100.10')).status).toBe(429);
    expect((await attempt('203.0.113.20')).status).toBe(401);
  });

  it('does not intercept mounted API paths (gate is page-scoped)', async () => {
    // /api/* is not a dashboard page; the gate must not 401 it with HTML.
    const res = await app.request('/api/v1/stats');
    expect(res.status).toBe(404); // no such dashboard route — not a 401 HTML page
  });
});
