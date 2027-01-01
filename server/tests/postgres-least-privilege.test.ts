/**
 * Optional least-privilege Postgres role integration test (skipped unless
 * APERTURE_TEST_DB_URL is a disposable database where the test user can
 * create roles). Uses a unique temporary role and cleans it up.
 */
import { describe, expect, it } from 'vitest';
import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import postgres from 'postgres';
import { eq, sql } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import { appendAudit, getAuditChainId } from '../src/audit/chain.js';
import { persistCheckin } from '../src/db/persist.js';
import { machines } from '../src/db/schema.js';
import { auditLog } from '../src/db/schema2.js';
import { auditCheckpoints } from '../src/db/schema9.js';
import { auditChainMeta } from '../src/db/schema18.js';
import { auditAnchorDeliveries } from '../src/db/schema19.js';

const url = process.env['APERTURE_TEST_DB_URL'];
const scriptPath = join(import.meta.dirname, '../../scripts/postgres-least-privilege.sql');

describe.skipIf(!url)('postgres least-privilege append-only role', () => {
  it('allows normal app/audit appends while denying audit UPDATE/DELETE/TRUNCATE', async () => {
    const role = `ap_app_${process.pid}_${Date.now()}`.toLowerCase();
    const password = randomBytes(24).toString('hex');
    const adminSql = postgres(url!, { max: 1, onnotice: () => undefined });
    const machine = `m_least_${process.pid}_${Date.now()}`;
    let adminDb: Awaited<ReturnType<typeof openDb>> | undefined;
    let restrictedDb: Awaited<ReturnType<typeof openDb>> | undefined;
    try {
      adminDb = await openDb(url!);
      const script = readFileSync(scriptPath, 'utf8').replace(/aperture_app/g, role);
      // Optional deployment script is idempotent and safe to re-run.
      await adminSql.unsafe(script);
      await adminSql.unsafe(script);
      await adminSql.unsafe(`ALTER ROLE "${role}" PASSWORD '${password}'`);
      const restrictedUrl = new URL(url!);
      restrictedUrl.username = role;
      restrictedUrl.password = password;
      restrictedDb = await openDb(restrictedUrl.toString(), { skipMigrations: true });

      // Normal non-audit table upsert/update is allowed.
      const checkin = {
        machineId: machine,
        hostname: 'least-host',
        userEmail: 'least@example.com',
        intervalMinutes: 30,
        pushedAt: new Date().toISOString(),
        batchesAcked: 1,
        sessionsShipped: 1,
        durationMs: 5,
        sourcesPresent: ['claude-code'],
      };
      await persistCheckin(restrictedDb.db, checkin);
      await persistCheckin(restrictedDb.db, { ...checkin, sessionsShipped: 2 });

      // Audit chain identity + append/read + checkpoint insert are allowed.
      const chainId = await getAuditChainId(restrictedDb.db);
      expect(chainId).toBeTruthy();
      const auditId = `least_${process.pid}_${randomUUID()}`;
      await appendAudit(restrictedDb.db, {
        id: auditId,
        actor: 'least@example.com',
        action: 'test.leastprivilege',
        target: machine,
      });
      const rows = await restrictedDb.db.select().from(auditLog).where(eq(auditLog.id, auditId));
      expect(rows).toHaveLength(1);
      expect(rows[0]?.action).toBe('test.leastprivilege');

      // INSERT into audit_checkpoints is allowed; roll the probe back so the
      // shared chain state is untouched.
      class RollbackProbe extends Error {}
      await expect(restrictedDb.db.transaction(async (tx) => {
        await tx.insert(auditCheckpoints).values({
          id: `ckpt_least_${randomUUID()}`,
          headHash: '0'.repeat(64),
          rowCount: 1,
          signature: 'test-signature',
        });
        throw new RollbackProbe();
      })).rejects.toBeInstanceOf(RollbackProbe);

      // Direct mutation of immutable audit tables is denied.
      const expectDenied = async (query: Promise<unknown>) => {
        let caught: unknown;
        try {
          await query;
        } catch (err) {
          caught = err;
        }
        expect(caught, 'expected query to be denied').toBeDefined();
        const cause = (caught as { cause?: { message?: string; code?: string } }).cause;
        const text = [
          (caught as Error).message,
          cause?.message ?? '',
          cause?.code ?? '',
        ].join(' ');
        expect(text).toMatch(/permission denied|42501/i);
      };
      await expectDenied(restrictedDb.db.update(auditLog)
        .set({ action: 'tampered' }).where(eq(auditLog.id, auditId)));
      await expectDenied(restrictedDb.db.delete(auditLog).where(eq(auditLog.id, auditId)));
      await expectDenied(restrictedDb.db.update(auditCheckpoints).set({ signature: 'tampered' }));
      await expectDenied(restrictedDb.db.delete(auditCheckpoints));
      await expectDenied(restrictedDb.db.update(auditChainMeta).set({ chainId: 'tampered' }));
      await expectDenied(restrictedDb.db.delete(auditAnchorDeliveries));
      await expectDenied(restrictedDb.db.execute(sql`TRUNCATE audit_log, audit_checkpoints`));
    } finally {
      await restrictedDb?.close();
      if (adminDb) {
        await adminDb.db.delete(machines).where(eq(machines.machineId, machine));
        await adminDb.close();
      }
      await adminSql.unsafe(`DROP OWNED BY "${role}"`).catch(() => undefined);
      await adminSql.unsafe(`DROP ROLE IF EXISTS "${role}"`).catch(() => undefined);
      await adminSql.end({ timeout: 5 });
    }
  }, 60_000);
});
