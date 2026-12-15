/**
 * Opaque, keyset-style pagination for high-volume read surfaces.
 *
 * Cursor = base64url(JSON {ts, id}); rows order by timestamp DESC then
 * id DESC, so the cursor is stable under concurrent inserts and avoids
 * the offset drift of page=N. Invalid cursors are a 422, never a silent
 * first page.
 */
import { sql } from 'drizzle-orm';
import type { AnyPgColumn } from 'drizzle-orm/pg-core';

export interface PageCursor {
  ts: string;
  id: string;
}

export function encodeCursor(ts: Date | string, id: string): string {
  return Buffer.from(JSON.stringify({ ts: ts instanceof Date ? ts.toISOString() : ts, id })).toString('base64url');
}

export function decodeCursor(raw: string | undefined): PageCursor | undefined {
  if (!raw) return undefined;
  try {
    const parsed = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8')) as Partial<PageCursor>;
    if (typeof parsed.ts !== 'string' || typeof parsed.id !== 'string' || parsed.id.length === 0 || parsed.id.length > 300) return undefined;
    const ts = new Date(parsed.ts);
    if (Number.isNaN(ts.getTime())) return undefined;
    return { ts: ts.toISOString(), id: parsed.id };
  } catch {
    return undefined;
  }
}

export function cursorIsValid(raw: string | undefined): boolean {
  return raw === undefined || decodeCursor(raw) !== undefined;
}

/** Inclusive UTC date bounds from YYYY-MM-DD query values. The end is
 * exclusive at the next UTC day so an entire "to" day is included. */
export function parseDateRange(from?: string, to?: string): { ok: true; from?: Date; before?: Date } | { ok: false } {
  const day = /^\d{4}-\d{2}-\d{2}$/;
  const start = from ? new Date(`${from}T00:00:00.000Z`) : undefined;
  const end = to ? new Date(`${to}T00:00:00.000Z`) : undefined;
  if (from && (!day.test(from) || Number.isNaN(start!.getTime()))) return { ok: false };
  if (to && (!day.test(to) || Number.isNaN(end!.getTime()))) return { ok: false };
  const before = end ? new Date(end.getTime() + 86_400_000) : undefined;
  if (start && before && start >= before) return { ok: false };
  return { ok: true, from: start, before };
}

/** WHERE clause after a cursor (strictly older rows in the fixed order). */
export function afterCursor(tsCol: AnyPgColumn, idCol: AnyPgColumn, cursor: PageCursor) {
  const ts = new Date(cursor.ts).toISOString();
  return sql`(${tsCol} < ${ts}::timestamptz OR (${tsCol} = ${ts}::timestamptz AND ${idCol} < ${cursor.id}))`;
}

export interface RenderedPage<T> {
  rows: T[];
  nextCursor?: string;
}

/** Slice a limit+1 query result and mint the cursor for the last row
 * actually returned (only when another row exists). */
export function renderPage<T>(
  fetched: T[],
  limit: number,
  ts: (row: T) => Date,
  id: (row: T) => string,
): RenderedPage<T> {
  const hasMore = fetched.length > limit;
  const rows = fetched.slice(0, limit);
  const last = rows[rows.length - 1];
  return {
    rows,
    ...(hasMore && last ? { nextCursor: encodeCursor(ts(last), id(last)) } : {}),
  };
}
