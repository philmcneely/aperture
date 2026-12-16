import { describe, expect, it } from 'vitest';
import { Hono } from 'hono';
import { securityHeaders } from '../src/security/headers.js';

function app(secure = false) {
  const a = new Hono();
  a.use('*', securityHeaders(secure));
  a.get('/app', (c) => c.text('ok'));
  a.get('/app/assets/app.js', (c) => c.text('ok'));
  a.get('/api/v1/test', (c) => c.json({ ok: true }));
  return a;
}

describe('security headers', () => {
  it('sets CSP/frame/content/referrer protections and no-store', async () => {
    const res = await app().request('/app');
    expect(res.headers.get('Content-Security-Policy')).toContain("frame-ancestors 'none'");
    expect(res.headers.get('Content-Security-Policy')).toContain("script-src 'self'");
    expect(res.headers.get('X-Frame-Options')).toBe('DENY');
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(res.headers.get('Referrer-Policy')).toBe('no-referrer');
    expect(res.headers.get('Cache-Control')).toBe('no-store');
    expect(res.headers.get('Strict-Transport-Security')).toBeNull();
  });

  it('uses immutable caching only for hashed SPA assets', async () => {
    const res = await app().request('/app/assets/app.js');
    expect(res.headers.get('Cache-Control')).toBe('public, max-age=31536000, immutable');
    const apiRes = await app().request('/api/v1/test');
    expect(apiRes.headers.get('Cache-Control')).toBe('no-store');
  });

  it('emits HSTS only when TLS is terminated', async () => {
    expect((await app(true).request('/app')).headers.get('Strict-Transport-Security')).toContain('max-age=31536000');
  });
});
