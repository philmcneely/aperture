import { describe, expect, it } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const src = join(import.meta.dirname, '../src');
const collectorDir = join(src, 'collector');

describe('collector trust-boundary imports', () => {
  it('standalone collector and pure protocol/core modules never import server DB/routes', () => {
    const files = [
      ...readdirSync(collectorDir).filter((f) => f.endsWith('.ts')).map((f) => join(collectorDir, f)),
      join(src, 'audit', 'core.ts'),
      join(src, 'audit', 'protocol.ts'),
    ];
    const forbidden = [
      /from\s+['"]drizzle-orm/, /from\s+['"]postgres['"]/,
      /from\s+['"]\.\.\/db\//, /from\s+['"]\.\.\/db\.js['"]/,
      /from\s+['"]\.\.\/serve\.js['"]/, /from\s+['"]\.\.\/serve['"]/,
      /from\s+['"]\.\.\/api\//, /from\s+['"]\.\.\/dashboard\//,
      /from\s+['"]\.\.\/auth\//,
    ];
    for (const file of files) {
      const text = readFileSync(file, 'utf8');
      for (const re of forbidden) {
        expect(re.test(text), `${file} matches forbidden import ${re}`).toBe(false);
      }
    }
  });
});
