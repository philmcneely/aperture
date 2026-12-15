import { cp, mkdir } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

// TypeScript compiles code but does not copy runtime assets. The DB
// migrator loads SQL + journal from dist/db/migrations; Docker and the
// packaged CLI must carry those files alongside dist.
const root = dirname(fileURLToPath(import.meta.url));
const src = join(root, '..', 'src', 'db', 'migrations');
const dst = join(root, '..', 'dist', 'db', 'migrations');
await mkdir(dirname(dst), { recursive: true });
await cp(src, dst, { recursive: true });
