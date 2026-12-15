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
