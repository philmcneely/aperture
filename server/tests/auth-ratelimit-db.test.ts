/** Shared/replica authentication throttling against disposable Postgres. */
import { createHash, randomUUID } from 'node:crypto';
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq, inArray, like, or } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { authFailureBuckets } from '../src/db/schema12.js';
import {
  PostgresFailureLimiter,
  authenticateWithLimit,
} from '../src/auth/ratelimit.js';

const url = process.env['APERTURE_TEST_DB_URL'];
const prefix = `auth_rl_${process.pid}_${randomUUID().replaceAll('-', '').slice(0, 12)}`;

describe.skipIf(!url)('PostgresFailureLimiter', () => {
  let db: Db;
  let replicaDb: Db;
  let close: () => Promise<void>;
  let closeReplica: () => Promise<void>;

  beforeAll(async () => {
    const opened = await openDb(url!);
    const replica = await openDb(url!);
    db = opened.db;
    close = opened.close;
    replicaDb = replica.db;
    closeReplica = replica.close;
  }, 30_000);

  afterAll(async () => {
    // Client keys contain the fixture prefix verbatim; credential keys are
    // hashes, so clean those up separately to avoid cross-run residue.
    const credentialKeys = ['raw-target-secret', 'first-bad', 'second-bad', 'third-bad']
      .map((value) => `credential:${createHash('sha256').update(`${prefix}:${value}`).digest('hex')}`);
    await db?.delete(authFailureBuckets).where(or(
      like(authFailureBuckets.bucketKey, `%${prefix}%`),
      inArray(authFailureBuckets.bucketKey, credentialKeys),
    ));
    await close?.();
    await closeReplica?.();
  });

  it('atomically shares client and credential counts across two replicas', async () => {
    const first = new PostgresFailureLimiter(db, 3, 60_000);
    const replica = new PostgresFailureLimiter(replicaDb, 3, 60_000);
    const keys = [`${prefix}:shared:client`, `${prefix}:shared:credential`];
    const results = await Promise.all(Array.from({ length: 12 }, (_, i) =>
      (i % 2 === 0 ? first : replica).recordFailures(keys)),
    );
    expect(results.filter((r) => r.allowed)).toHaveLength(3);
    expect(results.filter((r) => !r.allowed)).toHaveLength(9);
    for (const blocked of results.filter((r) => !r.allowed)) {
      expect(blocked.retryAfterMs).toBeGreaterThan(0);
      expect(blocked.retryAfterMs).toBeLessThanOrEqual(60_000);
      expect(blocked.remaining).toBe(0);
    }
    const persisted = await db.select().from(authFailureBuckets).where(eq(authFailureBuckets.bucketKey, keys[0]!));
    expect(persisted).toHaveLength(1);
    expect(persisted[0]!.failureCount).toBe(4); // saturated at limit+1
  });

  it('shares a credential-spray limit across clients while valid tokens remain immune', async () => {
    const first = new PostgresFailureLimiter(db, 2, 60_000);
    const replica = new PostgresFailureLimiter(replicaDb, 2, 60_000);
    const target = `${prefix}:raw-target-secret`;
    const valid = `${prefix}:valid-secret`;
    const bad = async () => false;
    expect(await authenticateWithLimit(target, `${prefix}:client:a`, bad, first)).toEqual({ kind: 'deny' });
    expect(await authenticateWithLimit(target, `${prefix}:client:b`, bad, replica)).toEqual({ kind: 'deny' });
    expect(await authenticateWithLimit(target, `${prefix}:client:c`, bad, replica)).toEqual({
      kind: 'throttle', retryAfterMs: expect.any(Number),
    });

    let validated = 0;
    expect(await authenticateWithLimit(valid, `${prefix}:client:c`, async () => {
      validated++;
      return true;
    }, first)).toEqual({ kind: 'allow' });
    expect(validated).toBe(1);

    // Only the fingerprint may persist; the raw credential must not.
    const clientRows = await db.select().from(authFailureBuckets).where(like(authFailureBuckets.bucketKey, `client:${prefix}%`));
    const fingerprint = `credential:${createHash('sha256').update(target).digest('hex')}`;
    const credentialRows = await db.select().from(authFailureBuckets).where(eq(authFailureBuckets.bucketKey, fingerprint));
    const rows = [...clientRows, ...credentialRows];
    expect(JSON.stringify(rows)).not.toContain('raw-target-secret');
    expect(JSON.stringify(rows)).not.toContain('valid-secret');
    expect(credentialRows).toHaveLength(1);
    expect(clientRows).toHaveLength(3);
  });

  it('keeps unrelated clients and credentials independent', async () => {
    const first = new PostgresFailureLimiter(db, 1, 60_000);
    const replica = new PostgresFailureLimiter(replicaDb, 1, 60_000);
    const target = `${prefix}:first-bad`;
    const bad = async () => false;
    expect(await authenticateWithLimit(target, `${prefix}:client:one`, bad, first)).toEqual({ kind: 'deny' });
    expect(await authenticateWithLimit(`${prefix}:second-bad`, `${prefix}:client:two`, bad, replica)).toEqual({ kind: 'deny' });
    expect(await authenticateWithLimit(target, `${prefix}:client:two`, bad, replica)).toMatchObject({ kind: 'throttle' });
    expect(await authenticateWithLimit(`${prefix}:third-bad`, `${prefix}:client:three`, bad, first)).toEqual({ kind: 'deny' });
  });

  it('resets expired windows and prunes stale credential buckets', async () => {
    const base = 1_700_000_000_000;
    const key = `${prefix}:expiry`;
    const staleKey = `${prefix}:stale`;
    const first = new PostgresFailureLimiter(db, 1, 1000);
    expect((await first.recordFailures([key], base)).allowed).toBe(true);
    expect((await first.recordFailures([key], base + 1)).allowed).toBe(false);
    await first.recordFailures([staleKey], base);

    // A fresh replica sweeps expired rows before starting the new window.
    const replica = new PostgresFailureLimiter(replicaDb, 1, 1000);
    expect((await replica.recordFailures([key], base + 1000)).allowed).toBe(true);
    const [reset] = await db.select().from(authFailureBuckets).where(eq(authFailureBuckets.bucketKey, key));
    expect(reset!.failureCount).toBe(1);
    expect(reset!.windowStartedAt.getTime()).toBe(base + 1000);
    expect(reset!.expiresAt.getTime()).toBe(base + 2000);
    const stale = await db.select().from(authFailureBuckets).where(eq(authFailureBuckets.bucketKey, staleKey));
    expect(stale).toEqual([]);
  });
});
