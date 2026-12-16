/**
 * Authentication-failure throttling for bearer-gated read APIs.
 *
 * Fixed-window, per-client counter keyed by address only (never token or
 * request content). Successful authentication clears the failure window,
 * so normal dashboard polling cannot trip the limiter. Durable/shared
 * buckets are intentionally out of scope; each server process enforces
 * its own window and fails closed if its in-memory table is saturated.
 */
import type { Context } from 'hono';
import { isIP } from 'node:net';

export interface FailureDecision {
  allowed: boolean;
  retryAfterMs: number;
  remaining: number;
}

interface Window {
  count: number;
  resetAt: number;
}

export class FailureLimiter {
  private readonly windows = new Map<string, Window>();
  private sweeps = 0;

  constructor(
    private readonly limit = 10,
    private readonly windowMs = 60_000,
    private readonly maxKeys = 10_000,
  ) {}

  check(key: string, now = Date.now()): FailureDecision {
    if (key.length > 100) return { allowed: false, retryAfterMs: this.windowMs, remaining: 0 };
    let w = this.windows.get(key);
    if (!w || w.resetAt <= now) {
      // Periodic sweep bounds memory even under rotating client addresses.
      if (this.sweeps++ % 500 === 0) {
        for (const [k, v] of this.windows) if (v.resetAt <= now) this.windows.delete(k);
      }
      if (this.windows.size >= this.maxKeys) {
        // Fail closed rather than evicting a currently-limited attacker.
        return { allowed: false, retryAfterMs: this.windowMs, remaining: 0 };
      }
      w = { count: 0, resetAt: now + this.windowMs };
      this.windows.set(key, w);
    }
    if (w.count >= this.limit) {
      return { allowed: false, retryAfterMs: Math.max(1, w.resetAt - now), remaining: 0 };
    }
    w.count++;
    return { allowed: true, retryAfterMs: 0, remaining: Math.max(0, this.limit - w.count) };
  }

  reset(key: string): void {
    this.windows.delete(key);
  }

  size(): number {
    return this.windows.size;
  }
}

export type AuthDecision =
  | { kind: 'allow' }
  | { kind: 'deny' }
  | { kind: 'throttle'; retryAfterMs: number };

/** Validate a bearer through the supplied resolver while throttling
 * failures. The resolver must return false for empty/unknown/revoked
 * credentials. Success resets the client window. */
export async function authenticateWithLimit(
  bearer: string,
  clientKey: string,
  validate: () => Promise<boolean>,
  limiter: FailureLimiter,
): Promise<AuthDecision> {
  if (bearer && await validate()) {
    limiter.reset(clientKey);
    return { kind: 'allow' };
  }
  const decision = limiter.check(clientKey);
  return decision.allowed ? { kind: 'deny' } : { kind: 'throttle', retryAfterMs: decision.retryAfterMs };
}

/**
 * Client key: socket address by default. X-Forwarded-For is trusted ONLY
 * when APERTURE_TRUST_PROXY=1 (i.e. a trusted reverse proxy strips
 * spoofed headers and appends the real source). Otherwise direct clients
 * could arbitrarily reset/bypass a forwarding-header bucket.
 */
export function authClientKey(c: Context, trustProxy: boolean): string {
  const env = (c.env ?? {}) as { incoming?: { socket?: { remoteAddress?: string } } };
  const remote = env.incoming?.socket?.remoteAddress ?? 'local';
  if (trustProxy) {
    const first = (c.req.header('x-forwarded-for') ?? '').split(',')[0]?.trim() ?? '';
    if (first && isIP(first)) return first;
  }
  if (isIP(remote)) return remote;
  return 'local';
}
