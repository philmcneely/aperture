import type { CollectorStoreConfig } from './config.js';
import type { CollectorStore } from './store.js';
import { DirCollectorStore } from './dir-store.js';

export function createCollectorStore(config: CollectorStoreConfig): CollectorStore {
  if (config.kind === 'dir') return new DirCollectorStore(config.dir);
  throw new Error('collector s3 store backend is not available in this build');
}
