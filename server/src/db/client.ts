/**
 * DB client + append-only migration runner.
 *
 * APERTURE_DB_URL enables Postgres persistence; without it the server
 * runs in-memory (solo/dev mode). Migrations are applied on boot and are
 * append-only — a shipped migration is never edited (house rule).
 */
import { drizzle } from 'drizzle-orm/postgres-js';
import { migrate } from 'drizzle-orm/postgres-js/migrator';
import postgres from 'postgres';
import { join } from 'node:path';
import * as schema from './schema.js';
import * as schema2 from './schema2.js';
import * as schema3 from './schema3.js';
import * as schema4 from './schema4.js';
import * as schema5 from './schema5.js';
import * as schema6 from './schema6.js';
import * as schema7 from './schema7.js';
import * as schema8 from './schema8.js';
import * as schema9 from './schema9.js';
import * as schema10 from './schema10.js';
import * as schema11 from './schema11.js';
import * as schema12 from './schema12.js';
import * as schema13 from './schema13.js';
import * as schema14 from './schema14.js';
import * as schema15 from './schema15.js';
import * as schema16 from './schema16.js';
import * as schema17 from './schema17.js';
import * as schema18 from './schema18.js';
import * as schema19 from './schema19.js';

const allSchema = { ...schema, ...schema2, ...schema3, ...schema4, ...schema5, ...schema6, ...schema7, ...schema8, ...schema9, ...schema10, ...schema11, ...schema12, ...schema13, ...schema14, ...schema15, ...schema16, ...schema17, ...schema18, ...schema19 };

export type Db = ReturnType<typeof drizzle<typeof allSchema>>;

export interface OpenDbOptions {
  /**
   * Skip schema migrations (for least-privilege app roles where an admin role
   * runs migrations separately). Also enabled by
   * APERTURE_DB_SKIP_MIGRATIONS=1.
   */
  skipMigrations?: boolean;
}

export async function openDb(
  url: string,
  opts: OpenDbOptions = {},
): Promise<{ db: Db; close: () => Promise<void> }> {
  // Migrations legitimately emit NOTICE for IF NOT EXISTS objects;
  // suppress PostgreSQL's verbose notice frames in normal server logs.
  const sql = postgres(url, { max: 5, onnotice: () => undefined });
  const db = drizzle(sql, { schema: allSchema });
  if (opts.skipMigrations || process.env['APERTURE_DB_SKIP_MIGRATIONS'] === '1') {
    return { db, close: () => sql.end() };
  }
  // Test files open the same disposable DB in parallel; serialize the
  // migrator with a Postgres advisory lock so concurrent CREATE TABLE
  // attempts can't race (drizzle's own check-then-create is not atomic).
  await sql`SELECT pg_advisory_lock(727073)`; // 'aperture' const
  try {
    await migrate(db, { migrationsFolder: join(import.meta.dirname, 'migrations') });
  } finally {
    await sql`SELECT pg_advisory_unlock(727073)`;
  }
  return { db, close: () => sql.end() };
}
