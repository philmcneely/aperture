import { useEffect, useState, useCallback } from 'react';

/** Fetch-on-mount hook with reload; shared by all dashboard pages.
 * pollMs > 0 re-fetches on an interval (live updates without SSE). */
export function useData<T>(fn: () => Promise<T>, deps: unknown[] = [], pollMs = 0): { data: T | undefined; error: string | undefined; reload: () => void } {
  const [data, setData] = useState<T | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  useEffect(() => {
    let live = true;
    const run = (): void => {
      fn().then(
        (d) => { if (live) { setData(d); setError(undefined); } },
        (e: unknown) => { if (live) setError(e instanceof Error ? e.message : String(e)); },
      );
    };
    run();
    const id = pollMs > 0 ? setInterval(run, pollMs) : undefined;
    return () => { live = false; if (id !== undefined) clearInterval(id); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick, pollMs]);
  return { data, error, reload };
}

