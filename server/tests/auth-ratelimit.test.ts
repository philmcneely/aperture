/** Authentication failure throttling — pure, deterministic tests. */
import { describe, expect, it } from 'vitest';
import { FailureLimiter, authenticateWithLimit } from '../src/auth/ratelimit.js';

describe('FailureLimiter', () => {
  it('allows N failures, then returns a bounded retry window and client isolation', () => {
    const limiter = new FailureLimiter(3, 60_000);
    expect(limiter.check('1.2.3.4', 1000).allowed).toBe(true);
    expect(limiter.check('1.2.3.4', 1001).remaining).toBe(1);
    expect(limiter.check('1.2.3.4', 1002).allowed).toBe(true);
    const denied = limiter.check('1.2.3.4', 1003);
    expect(denied.allowed).toBe(false);
    expect(denied.retryAfterMs).toBeGreaterThan(0);
    // A different client has an independent window.
    expect(limiter.check('5.6.7.8', 1003).allowed).toBe(true);
  });

  it('starts a fresh window after expiry and reset clears a key immediately', () => {
    const limiter = new FailureLimiter(1, 1000);
    expect(limiter.check('client', 0).allowed).toBe(true);
    expect(limiter.check('client', 1).allowed).toBe(false);
    expect(limiter.check('client', 1001).allowed).toBe(true);
    limiter.reset('client');
    expect(limiter.check('client', 1002).allowed).toBe(true);
    expect(limiter.size()).toBe(1);
  });

  it('bounds key memory and fails closed when full', () => {
    const limiter = new FailureLimiter(2, 1000, 2);
    expect(limiter.check('a', 0).allowed).toBe(true);
    expect(limiter.check('b', 0).allowed).toBe(true);
    const denied = limiter.check('c', 1);
    expect(denied.allowed).toBe(false);
    expect(denied.retryAfterMs).toBeGreaterThan(0);
  });
});

describe('authenticateWithLimit', () => {
  it('throttles failures and validates without counting empty credentials twice', async () => {
    const limiter = new FailureLimiter(2, 60_000);
    let validated = 0;
    const validate = async () => { validated++; return false; };
    expect(await authenticateWithLimit('bad', 'client', validate, limiter)).toEqual({ kind: 'deny' });
    expect(validated).toBe(1);
    expect(await authenticateWithLimit('', 'client', validate, limiter)).toEqual({ kind: 'deny' });
    expect(validated).toBe(1); // empty bearer short-circuits resolver
    const blocked = await authenticateWithLimit('bad', 'client', validate, limiter);
    expect(blocked.kind).toBe('throttle');
    if (blocked.kind === 'throttle') {
      expect(blocked.retryAfterMs).toBeGreaterThan(0);
      expect(blocked.retryAfterMs).toBeLessThanOrEqual(60_000);
    }
  });

  it('successful auth resets the client window so polling never trips', async () => {
    const limiter = new FailureLimiter(2, 60_000);
    const bad = async () => false;
    expect((await authenticateWithLimit('bad', 'client', bad, limiter)).kind).toBe('deny');
    expect((await authenticateWithLimit('good', 'client', async () => true, limiter)).kind).toBe('allow');
    expect((await authenticateWithLimit('bad', 'client', bad, limiter)).kind).toBe('deny');
    expect((await authenticateWithLimit('bad', 'client', bad, limiter)).kind).toBe('deny');
    expect((await authenticateWithLimit('bad', 'client', bad, limiter)).kind).toBe('throttle');
  });
});
