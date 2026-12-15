import { useEffect, useState, useCallback } from 'react';

/** Fetch-on-mount hook with reload; shared by all dashboard pages.
 * pollMs > 0 re-fetches on an interval (live updates without SSE). */
export function useData<T>(fn: () => Promise<T>, deps: unknown[] = [], pollMs = 0): { data: T | undefined; error: string | undefined; loading: boolean; reload: () => void } {
  const [data, setData] = useState<T | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  useEffect(() => {
    let live = true;
    const run = (): void => {
      setLoading(true);
      fn().then(
        (d) => { if (live) { setData(d); setError(undefined); setLoading(false); } },
        (e: unknown) => { if (live) { setError(e instanceof Error ? e.message : String(e)); setLoading(false); } },
      );
    };
    run();
    const id = pollMs > 0 ? setInterval(run, pollMs) : undefined;
    return () => { live = false; if (id !== undefined) clearInterval(id); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick, pollMs]);
  return { data, error, loading, reload };
}

export interface CursorPage<T> {
  items: T[];
  nextCursor?: string;
}

/** Cursor-paginated list: first page on mount/filter change, then append
 * via Load more. Keeps loaded rows while fetching the next page. */
export function useCursorPages<T>(
  loader: (cursor?: string) => Promise<CursorPage<T>>,
  deps: unknown[] = [],
): { items: T[]; loading: boolean; error: string | undefined; hasMore: boolean; loadMore: () => void; reload: () => void } {
  const [items, setItems] = useState<T[]>([]);
  const [nextCursor, setNextCursor] = useState<string | undefined>(undefined);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let live = true;
    setItems([]);
    setNextCursor(undefined);
    setLoading(true);
    loader().then(
      (page) => {
        if (!live) return;
        setItems(page.items);
        setNextCursor(page.nextCursor);
        setError(undefined);
        setLoading(false);
      },
      (e: unknown) => {
        if (!live) return;
        setError(e instanceof Error ? e.message : String(e));
        setLoading(false);
      },
    );
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);

  const loadMore = (): void => {
    if (!nextCursor || loading) return;
    setLoading(true);
    loader(nextCursor).then(
      (page) => {
        setItems((old) => [...old, ...page.items]);
        setNextCursor(page.nextCursor);
        setLoading(false);
      },
      (e: unknown) => {
        setError(e instanceof Error ? e.message : String(e));
        setLoading(false);
      },
    );
  };

  return {
    items,
    loading,
    error,
    hasMore: Boolean(nextCursor),
    loadMore,
    reload: () => setTick((t) => t + 1),
  };
}

