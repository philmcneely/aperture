/** Authentication failure throttling — deterministic in-memory tests. */
import { describe, expect, it } from 'vitest';
import type { Context } from 'hono';
import {
  FailureLimiter,
  authenticateWithLimit,
  authClientKey,
} from '../src/auth/ratelimit.js';
import type { AuthFailureLimiter } from '../src/auth/ratelimit.js';

describe('FailureLimiter', () => {
  it('allows N failures, then returns a bounded retry window', async () => {
    const limiter = new FailureLimiter(3, 60_000);
    expect(await limiter.recordFailures(['client:a', 'credential:x'], 1000)).toEqual({
      allowed: true, retryAfterMs: 0, remaining: 2,
    });
    expect((await limiter.recordFailures(['client:a', 'credential:x'], 1001)).remaining).toBe(1);
    expect((await limiter.recordFailures(['client:a', 'credential:x'], 1002)).allowed).toBe(true);
    const denied = await limiter.recordFailures(['client:a', 'credential:x'], 1003);
    expect(denied.allowed).toBe(false);
    expect(denied.remaining).toBe(0);
    expect(denied.retryAfterMs).toBe(59_997);
    expect(limiter.size()).toBe(2);
  });

  it('keeps client and credential buckets independent', async () => {
    const limiter = new FailureLimiter(1, 1000);
    const first = await limiter.recordFailures(['client:a', 'credential:shared']);
    // A different client still shares the targeted credential bucket.
    expect((await limiter.recordFailures(['client:b', 'credential:shared'])).allowed).toBe(false);
    expect((await limiter.recordFailures(['client:c', 'credential:other'])).allowed).toBe(true);
    expect(first.allowed).toBe(true);
  });

  it('starts a fresh fixed window after expiry and sweeps old keys', async () => {
    const limiter = new FailureLimiter(1, 1000);
    expect((await limiter.recordFailures(['client'], 0)).allowed).toBe(true);
    expect((await limiter.recordFailures(['client'], 1)).allowed).toBe(false);
    const fresh = await limiter.recordFailures(['client'], 1001);
    expect(fresh.allowed).toBe(true);
    expect(fresh.remaining).toBe(0);
    expect(limiter.size()).toBe(1);
  });

  it('bounds key memory and fails closed when full or oversized', async () => {
    const limiter = new FailureLimiter(2, 1000, 2);
    expect((await limiter.recordFailures(['a'], 0)).allowed).toBe(true);
    expect((await limiter.recordFailures(['b'], 0)).allowed).toBe(true);
    const denied = await limiter.recordFailures(['c'], 1);
    expect(denied.allowed).toBe(false);
    expect(denied.retryAfterMs).toBe(1000);
    expect((await limiter.recordFailures(['x'.repeat(161)], 1)).allowed).toBe(false);
    expect(limiter.size()).toBe(2);
    // Expired-key sweep reclaims space on the next new key.
    expect((await limiter.recordFailures(['c'], 1001)).allowed).toBe(true);
  });
});

describe('authenticateWithLimit', () => {
  it('validates non-empty credentials once and only consumes one bucket for empty ones', async () => {
    const limiter = new FailureLimiter(2, 60_000);
    let validated = 0;
    const validate = async () => { validated++; return false; };
    expect(await authenticateWithLimit('bad', 'client', validate, limiter)).toEqual({ kind: 'deny' });
    expect(validated).toBe(1);
    expect(await authenticateWithLimit('', 'client', validate, limiter)).toEqual({ kind: 'deny' });
    expect(validated).toBe(1); // empty bearer short-circuits resolver
    expect(limiter.size()).toBe(2); // client + fingerprint, never another empty-fingerprint row
    expect((await authenticateWithLimit('bad', 'client', validate, limiter)).kind).toBe('throttle');
    expect(validated).toBe(2);
  });

  it('throttles a targeted credential across clients without blocking valid credentials', async () => {
    const limiter = new FailureLimiter(2, 60_000);
    const bad = async () => false;
    expect((await authenticateWithLimit('target-secret', 'client:a', bad, limiter)).kind).toBe('deny');
    expect((await authenticateWithLimit('target-secret', 'client:b', bad, limiter)).kind).toBe('deny');
    expect((await authenticateWithLimit('target-secret', 'client:a', bad, limiter)).kind).toBe('throttle');
    expect((await authenticateWithLimit('target-secret', 'client:c', bad, limiter)).kind).toBe('throttle');
    expect((await authenticateWithLimit('target-secret', 'client:c', bad, limiter)).kind).toBe('throttle');

    // Success is evaluated before counters: neither a full client bucket
    // nor a full credential bucket can deny a legitimate credential.
    expect((await authenticateWithLimit('valid-secret', 'client:a', async () => true, limiter)).kind).toBe('allow');
    expect((await authenticateWithLimit('other-bad', 'client:d', bad, limiter)).kind).toBe('deny');
  });

  it('absorbs a rotating-token flood without locking out a different client', async () => {
    const limiter = new FailureLimiter(1, 60_000);
    const bad = async () => false;
    const outcomes = [];
    for (let i = 0; i < 25; i++) {
      outcomes.push(await authenticateWithLimit(`random-token-${i}`, 'attacker', bad, limiter));
    }
    expect(outcomes.filter((d) => d.kind === 'deny')).toHaveLength(1);
    expect(outcomes.filter((d) => d.kind === 'throttle')).toHaveLength(24);
    // Even the same address is not locked out when its token is valid.
    expect((await authenticateWithLimit('valid-secret', 'attacker', async () => true, limiter)).kind).toBe('allow');
    expect((await authenticateWithLimit('valid-secret', 'other-client', async () => true, limiter)).kind).toBe('allow');
    expect((await authenticateWithLimit('new-random-token', 'other-client', bad, limiter)).kind).toBe('deny');
  });

  it('fails closed on counter-store errors but preserves valid-token immunity', async () => {
    const unavailable: AuthFailureLimiter = {
      windowMs: 1000,
      recordFailures: async () => { throw new Error('store unavailable'); },
    };
    expect(await authenticateWithLimit('bad', 'client', async () => false, unavailable)).toEqual({
      kind: 'throttle', retryAfterMs: 1000,
    });
    expect(await authenticateWithLimit('good', 'client', async () => true, unavailable)).toEqual({ kind: 'allow' });
  });
});

describe('authClientKey', () => {
  const context = (remote: string, forwarded?: string): Context => ({
    env: { incoming: { socket: { remoteAddress: remote } } },
    req: { header: (name: string) => name === 'x-forwarded-for' ? forwarded : undefined },
  }) as unknown as Context;

  it('uses socket addresses unless proxy headers are explicitly trusted', () => {
    const c = context('192.0.2.10', '198.51.100.20, 192.0.2.1');
    expect(authClientKey(c, false)).toBe('192.0.2.10');
    expect(authClientKey(c, true)).toBe('198.51.100.20');
  });

  it('falls back to the socket address for malformed forwarded values', () => {
    expect(authClientKey(context('192.0.2.10', 'not-an-ip, 198.51.100.20'), true)).toBe('192.0.2.10');
    expect(authClientKey({} as Context, true)).toBe('local');
  });
});
