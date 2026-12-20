/**
 * Collector health — checkins + fleet classification.
 *
 * POST /api/v1/collector/checkin (bearer, JSON — counts only, no content)
 * GET  /api/v1/machines        (health per machine)
 *
 * Classification vs the machine's OWN push interval:
 *   ok      — pinging on schedule, last push succeeded
 *   failing — still pinging, but pushes erroring
 *   late    — missed 3+ expected pushes
 *   silent  — no ping past staleHours (default 72h)
 */
import { Hono } from 'hono';
import { z } from 'zod';

export const CoverageDiagnosticSchema = z.object({
  kind: z.string().min(1).max(64),
  count: z.number().int().nonnegative().max(1_000_000),
  message: z.string().max(200).optional(),
});

export const CoverageIntegrationSchema = z.object({
  agent: z.string().min(1).max(100),
  detected: z.boolean(),
  sessions: z.number().int().nonnegative().max(1_000_000),
  events: z.number().int().nonnegative().max(1_000_000),
  lastObservedAt: z.string().datetime({ offset: true }).optional(),
  hookInstalled: z.boolean(),
  diagnostics: z.array(CoverageDiagnosticSchema).max(20).optional(),
});

export const CheckinSchema = z.object({
  machineId: z.string().min(1).max(128),
  hostname: z.string().min(1).max(253),
  userEmail: z.string().email(),
  intervalMinutes: z.number().int().positive().max(1440),
  pushedAt: z.string().datetime({ offset: true }),
  batchesAcked: z.number().int().nonnegative(),
  sessionsShipped: z.number().int().nonnegative(),
  durationMs: z.number().int().nonnegative(),
  sourceErrors: z.array(z.string().max(500)).max(50).optional(),
  sourcesPresent: z.array(z.string().max(100)).max(50),
  coverageVersion: z.number().int().positive().max(1000).optional(),
  coverage: z.array(CoverageIntegrationSchema).max(100).optional(),
});
export type Checkin = z.infer<typeof CheckinSchema>;
export type CoverageDiagnostic = z.infer<typeof CoverageDiagnosticSchema>;
export type CoverageIntegration = z.infer<typeof CoverageIntegrationSchema>;

export type MachineHealth = 'ok' | 'failing' | 'late' | 'silent';

export interface MachineRecord {
  machineId: string;
  hostname: string;
  userEmail: string;
  intervalMinutes: number;
  lastCheckin: string;
  lastCheckinMs: number;
  batchesAcked: number;
  sessionsShipped: number;
  sourceErrors: string[];
  sourcesPresent: string[];
  coverageVersion?: number;
  coverage?: CoverageIntegration[];
  health: MachineHealth;
}

export interface CollectorOptions {
  tokens: Set<string>;
  staleHours?: number;
  now?: () => number;
  /** Optional durable sink (Postgres) called after validation. */
  onCheckin?: (ck: Checkin) => void | Promise<void>;
}

export function classify(
  lastMs: number,
  intervalMinutes: number,
  hasErrors: boolean,
  nowMs: number,
  staleHours: number,
): MachineHealth {
  const ageMin = (nowMs - lastMs) / 60_000;
  if (ageMin > staleHours * 60) return 'silent';
  if (ageMin > intervalMinutes * 3) return 'late';
  if (hasErrors) return 'failing';
  return 'ok';
}

export function collectorRoutes(opts: CollectorOptions): {
  routes: Hono;
  machines: Map<string, MachineRecord>;
} {
  const app = new Hono();
  const machines = new Map<string, MachineRecord>();
  const staleHours = opts.staleHours ?? 72;
  const now = opts.now ?? Date.now;

  app.post('/api/v1/collector/checkin', async (c) => {
    const auth = c.req.header('Authorization') ?? '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    if (!opts.tokens.has(token)) return c.json({ error: 'unauthorized' }, 401);
    const parsed = CheckinSchema.safeParse(await c.req.json().catch(() => undefined));
    if (!parsed.success) {
      return c.json({ error: 'invalid checkin', issues: parsed.error.issues.slice(0, 5) }, 422);
    }
    const ck = parsed.data;
    const ms = Date.parse(ck.pushedAt);
    machines.set(ck.machineId, {
      machineId: ck.machineId,
      hostname: ck.hostname,
      userEmail: ck.userEmail,
      intervalMinutes: ck.intervalMinutes,
      lastCheckin: ck.pushedAt,
      lastCheckinMs: ms,
      batchesAcked: ck.batchesAcked,
      sessionsShipped: ck.sessionsShipped,
      sourceErrors: ck.sourceErrors ?? [],
      sourcesPresent: ck.sourcesPresent,
      ...(ck.coverageVersion !== undefined ? { coverageVersion: ck.coverageVersion } : {}),
      ...(ck.coverage !== undefined ? { coverage: ck.coverage } : {}),
      health: classify(ms, ck.intervalMinutes, (ck.sourceErrors ?? []).length > 0, now(), staleHours),
    });
    await opts.onCheckin?.(ck);
    return c.json({ ok: true });
  });

  app.get('/api/v1/machines', (c) => {
    const nowMs = now();
    const out = [...machines.values()].map((m) => ({
      ...m,
      // Recompute at read time so late/silent transitions show without
      // waiting for the next checkin.
      health: classify(m.lastCheckinMs, m.intervalMinutes, m.sourceErrors.length > 0, nowMs, staleHours),
    }));
    return c.json({ machines: out });
  });

  return { routes: app, machines };
}
