/**
 * Authentication-failure throttling for bearer-gated API reads and the
 * browser login form. Failures consume independent client-address and
 * credential-fingerprint buckets; raw credentials never persist. Successful
 * authentication bypasses existing buckets, so a token flood cannot lock
 * a legitimate credential out. Postgres makes counters shared by replicas.
 */
import type { Context } from 'hono';
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { lte, sql } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { authFailureBuckets } from '../db/schema12.js';

export interface FailureDecision {
  allowed: boolean;
  retryAfterMs: number;
  remaining: number;
}

export interface AuthFailureLimiter {
  readonly windowMs: number;
  /** Atomically record one failure in every bucket. An over-limit result
   * is a throttle decision; otherwise the request still receives 401. */
  recordFailures(bucketKeys: readonly string[], now?: number): Promise<FailureDecision>;
}

function normalizeLimit(limit: number): number {
  return Number.isFinite(limit) ? Math.max(1, Math.trunc(limit)) : 10;
}

function normalizeWindow(windowMs: number): number {
  return Number.isFinite(windowMs) ? Math.max(1, Math.trunc(windowMs)) : 60_000;
}

function credentialBucket(bearer: string): string {
  return `credential:${createHash('sha256').update(bearer).digest('hex')}`;
}

function clientBucket(clientKey: string): string {
  return `client:${clientKey}`;
}

/** In-memory fallback for solo/local mode. Postgres mode uses the shared
 * implementation below; both enforce identical fixed-window semantics. */
export class FailureLimiter implements AuthFailureLimiter {
  private readonly windows = new Map<string, { count: number; resetAt: number }>();
  private readonly limit: number;
  private sweeps = 0;

  constructor(
    limit = 10,
    readonly windowMs = 60_000,
    private readonly maxKeys = 10_000,
  ) {
    this.limit = normalizeLimit(limit);
    this.windowMs = normalizeWindow(windowMs);
  }

  async recordFailures(bucketKeys: readonly string[], now = Date.now()): Promise<FailureDecision> {
    let blockedUntil = 0;
    let remaining = this.limit;
    for (const key of bucketKeys) {
      if (key.length > 160) {
        return { allowed: false, retryAfterMs: this.windowMs, remaining: 0 };
      }
      let w = this.windows.get(key);
      if (!w || w.resetAt <= now) {
        // Periodic sweep bounds memory under rotating clients/tokens.
        if (this.sweeps++ % 500 === 0) {
          for (const [k, v] of this.windows) if (v.resetAt <= now) this.windows.delete(k);
        }
        if (this.windows.size >= this.maxKeys) {
          for (const [k, v] of this.windows) if (v.resetAt <= now) this.windows.delete(k);
          // Fail closed instead of evicting a currently-limited attacker.
          if (this.windows.size >= this.maxKeys) {
            return { allowed: false, retryAfterMs: this.windowMs, remaining: 0 };
          }
        }
        w = { count: 0, resetAt: now + this.windowMs };
        this.windows.set(key, w);
      }
      // Saturate at limit+1 so repeated requests during a long window
      // cannot grow the stored count without bound.
      w.count = Math.min(w.count + 1, this.limit + 1);
      remaining = Math.min(remaining, Math.max(0, this.limit - w.count));
      if (w.count > this.limit) blockedUntil = Math.max(blockedUntil, w.resetAt);
    }
    return blockedUntil > 0
      ? { allowed: false, retryAfterMs: Math.max(1, blockedUntil - now), remaining: 0 }
      : { allowed: true, retryAfterMs: 0, remaining };
  }

  size(): number {
    return this.windows.size;
  }
}

export class PostgresFailureLimiter implements AuthFailureLimiter {
  private readonly limit: number;
  private nextSweepAt = 0;

  constructor(
    private readonly db: Db,
    limit = 10,
    readonly windowMs = 60_000,
  ) {
    this.limit = normalizeLimit(limit);
    this.windowMs = normalizeWindow(windowMs);
  }

  async pruneExpired(now = Date.now()): Promise<void> {
    await this.db.delete(authFailureBuckets)
      .where(lte(authFailureBuckets.expiresAt, new Date(now)));
  }

  async recordFailures(bucketKeys: readonly string[], now = Date.now()): Promise<FailureDecision> {
    const keys = [...new Set(bucketKeys)];
    if (keys.length === 0 || keys.some((key) => key.length > 160)) {
      return { allowed: false, retryAfterMs: this.windowMs, remaining: 0 };
    }
    const nowDate = new Date(now);
    const resetAt = new Date(now + this.windowMs);
    // Raw SQL fragments bypass Drizzle's timestamp column encoder.
    const nowSql = nowDate.toISOString();
    const resetSql = resetAt.toISOString();

    // Opportunistic cleanup bounds per-credential state after one window.
    // Cleanup failures are ignored; the UPSERT below still decides auth.
    if (now >= this.nextSweepAt) {
      this.nextSweepAt = now + 60_000;
      await this.pruneExpired(now).catch(() => undefined);
    }

    // One multi-row UPSERT is atomic even across server replicas. The first
    // failure starts a fixed window; later failures saturate at limit+1.
    const rows = await this.db.insert(authFailureBuckets)
      .values(keys.map((bucketKey) => ({
        bucketKey,
        failureCount: 1,
        windowStartedAt: nowDate,
        expiresAt: resetAt,
      })))
      .onConflictDoUpdate({
        target: authFailureBuckets.bucketKey,
        set: {
          failureCount: sql`CASE
            WHEN ${authFailureBuckets.expiresAt} <= CAST(${nowSql} AS timestamptz) THEN 1
            WHEN ${authFailureBuckets.failureCount} < ${this.limit}
            THEN ${authFailureBuckets.failureCount} + 1
            ELSE ${this.limit + 1}
          END`,
          windowStartedAt: sql`CASE
            WHEN ${authFailureBuckets.expiresAt} <= CAST(${nowSql} AS timestamptz)
            THEN CAST(${nowSql} AS timestamptz)
            ELSE ${authFailureBuckets.windowStartedAt}
          END`,
          expiresAt: sql`CASE
            WHEN ${authFailureBuckets.expiresAt} <= CAST(${nowSql} AS timestamptz)
            THEN CAST(${resetSql} AS timestamptz)
            ELSE ${authFailureBuckets.expiresAt}
          END`,
        },
      })
      .returning({
        bucketKey: authFailureBuckets.bucketKey,
        failureCount: authFailureBuckets.failureCount,
        expiresAt: authFailureBuckets.expiresAt,
      });

    if (rows.length === 0) return { allowed: false, retryAfterMs: this.windowMs, remaining: 0 };
    const limited = rows.some((row) => row.failureCount > this.limit);
    const remaining = limited
      ? 0
      : Math.min(...rows.map((row) => Math.max(0, this.limit - row.failureCount)));
    const retryAfterMs = limited
      ? Math.min(this.windowMs, Math.max(1, ...rows.map((row) => row.expiresAt.getTime() - now)))
      : 0;
    return { allowed: !limited, retryAfterMs, remaining };
  }
}

export type AuthDecision =
  | { kind: 'allow' }
  | { kind: 'deny' }
  | { kind: 'throttle'; retryAfterMs: number };

/** Validate a bearer before consulting failure counters. A valid credential
 * is never throttled, even when its client or fingerprint bucket is full.
 * Empty credentials short-circuit the resolver and only consume the client
 * bucket. Counter-store outages fail closed. */
export async function authenticateWithLimit(
  bearer: string,
  clientKey: string,
  validate: () => Promise<boolean>,
  limiter: AuthFailureLimiter,
): Promise<AuthDecision> {
  if (bearer && await validate()) return { kind: 'allow' };
  const keys = [clientBucket(clientKey)];
  if (bearer) keys.push(credentialBucket(bearer));
  let decision: FailureDecision;
  try {
    decision = await limiter.recordFailures(keys);
  } catch {
    return { kind: 'throttle', retryAfterMs: limiter.windowMs };
  }
  return decision.allowed ? { kind: 'deny' } : { kind: 'throttle', retryAfterMs: decision.retryAfterMs };
}

function normalizeIp(ip: string): string {
  const lower = ip.trim().toLowerCase();
  if (lower.length > 0 && isIP(lower) !== 0) return lower;
  return '';
}

/**
 * Client key: socket address by default. X-Forwarded-For is trusted ONLY
 * when APERTURE_TRUST_PROXY=1 and the edge proxy overwrites incoming values.
 * Otherwise direct clients could spoof or bypass an address bucket.
 */
export function authClientKey(c: Context, trustProxy: boolean): string {
  const env = (c.env ?? {}) as { incoming?: { socket?: { remoteAddress?: string } } };
  const remote = normalizeIp(env.incoming?.socket?.remoteAddress ?? '');
  if (trustProxy) {
    const first = (c.req?.header?.('x-forwarded-for') ?? '').split(',')[0] ?? '';
    const forwarded = normalizeIp(first);
    if (forwarded) return forwarded;
  }
  return remote || 'local';
}
