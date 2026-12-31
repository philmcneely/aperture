import type { CollectorStoreConfig } from './config.js';
import type { CollectorStore } from './store.js';
import { DirCollectorStore } from './dir-store.js';
import { S3CollectorStore } from './s3-store.js';
import type { S3StoreClient } from './s3-store.js';

export async function createCollectorStore(
  config: CollectorStoreConfig,
  opts: { s3Client?: S3StoreClient; now?: () => Date } = {},
): Promise<CollectorStore> {
  if (config.kind === 'dir') return new DirCollectorStore(config.dir);
  return new S3CollectorStore(config, opts);
}
