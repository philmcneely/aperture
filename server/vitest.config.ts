import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // Unit tier only in Phase 0 — no I/O beyond fixture reads.
    include: ['tests/**/*.test.ts'],
    hookTimeout: 30_000,
    // DB-backed tests run full detection passes over a shared disposable
    // Postgres; as the suite grew, 5s became flaky under parallel load.
    testTimeout: 30_000,
  },
});
