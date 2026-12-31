import { afterEach, describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, statSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateSignKey } from '../src/crypto/sign.js';
import { canonical, sha256Hex } from '../src/audit/core.js';
import {
  DirectoryAnchorSink, S3AnchorSink, checkpointArtifactKey, checkpointArtifactBody,
} from '../src/audit/anchor/sinks.js';
import { parseCheckpointArtifact } from '../src/audit/protocol.js';
import { makeCheckpointArtifact, makeEntries } from './collector-helpers.js';

const roots: string[] = [];
function tempRoot(): string {
  const dir = mkdtempSync(join(tmpdir(), 'aperture-anchor-sinks-'));
  roots.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface FakeObject {
  body: string;
  versionId: string;
  etag: string;
  input: Record<string, unknown>;
}

class FakeS3 {
  readonly objects = new Map<string, FakeObject>();
  version = 0;

  async send(command: unknown): Promise<unknown> {
    const cmd = command as { input: Record<string, unknown> };
    const input = cmd.input;
    if ('Key' in input && 'Body' in input) {
      const key = String(input['Key']);
      if (input['IfNoneMatch'] !== '*') throw new Error('missing IfNoneMatch');
      if (this.objects.has(key)) {
        throw Object.assign(new Error('precondition failed'), {
          name: 'PreconditionFailed', $metadata: { httpStatusCode: 412 },
        });
      }
      this.version++;
      const versionId = `v${this.version}`;
      const etag = `etag-${this.version}`;
      this.objects.set(key, {
        body: String(input['Body']),
        versionId,
        etag,
        input,
      });
      return { VersionId: versionId, ETag: etag };
    }
    if ('Key' in input) {
      const obj = this.objects.get(String(input['Key']));
      if (!obj) {
        throw Object.assign(new Error('not found'), {
          name: 'NoSuchKey', $metadata: { httpStatusCode: 404 },
        });
      }
      return {
        VersionId: obj.versionId,
        ETag: obj.etag,
        ContentLength: Buffer.byteLength(obj.body, 'utf8'),
        Body: { transformToString: async () => obj.body },
      };
    }
    throw new Error('unexpected command');
  }
}

describe('server checkpoint sinks', () => {
  const server = generateSignKey(65);
  const chainId = 'chain_sinks';
  const entries = makeEntries(2);
  const artifact = makeCheckpointArtifact(server.privateSeed, {
    chainId, checkpointSeq: 1, headEntry: entries[1]!, rowCount: 2, previous: null,
  });

  it('directory sink writes once with private permissions and refuses conflicts/symlinks', async () => {
    const root = tempRoot();
    const sink = new DirectoryAnchorSink({ dir: root, sinkId: 'directory' });
    const published = await sink.publishCheckpoint(chainId, artifact);
    expect(published.storage.backend).toBe('dir');
    expect(published.receipt.format).toBe('aperture-audit-anchor-receipt-v1');
    expect(published.receipt.artifactSha256).toBe(sha256Hex(canonical(artifact)));
    const file = published.storage.uri;
    expect(statSync(file).mode & 0o777).toBe(0o600);
    const checkpointsDir = join(root, chainId, 'checkpoints');
    expect(statSync(checkpointsDir).mode & 0o777).toBe(0o700);
    expect(parseCheckpointArtifact(JSON.parse(readFileSync(file, 'utf8')))).toEqual(artifact);

    const duplicate = await sink.publishCheckpoint(chainId, artifact);
    expect(duplicate.storage.uri).toBe(file);
    const modified = { ...artifact, signature: artifact.signature.slice(0, -4) + 'AAAA' };
    await expect(sink.publishCheckpoint(chainId, modified)).rejects.toThrow(/conflict/);

    const linkParent = tempRoot();
    const link = join(linkParent, 'root-link');
    symlinkSync(root, link);
    expect(() => new DirectoryAnchorSink({ dir: link })).toThrow(/symlinks refused/);
  });

  it('S3 sink uses conditional writes + Object Lock headers, verifies existing objects, and never deletes', async () => {
    const fake = new FakeS3();
    const sink = new S3AnchorSink({
      config: {
        kind: 's3', sinkId: 's3', bucket: 'bucket', prefix: 'anchors/prod',
        region: 'us-east-1', objectLockMode: 'compliance', retentionDays: 30,
      },
      client: fake,
      now: () => new Date('2026-12-30T12:00:00.000Z'),
    });
    const published = await sink.publishCheckpoint(chainId, artifact);
    const key = checkpointArtifactKey('anchors/prod', chainId, artifact);
    expect(published.storage).toMatchObject({
      backend: 's3', uri: `s3://bucket/${key}`, versionId: 'v1', etag: 'etag-1',
    });
    const stored = fake.objects.get(key)!;
    expect(stored.input['IfNoneMatch']).toBe('*');
    expect(stored.input['ObjectLockMode']).toBe('COMPLIANCE');
    expect((stored.input['ObjectLockRetainUntilDate'] as Date).toISOString()).toBe('2027-01-29T12:00:00.000Z');
    expect(stored.body).toBe(checkpointArtifactBody(artifact));
    expect(published.receipt.artifactSha256).toBe(sha256Hex(canonical(artifact)));

    const duplicate = await sink.publishCheckpoint(chainId, artifact);
    expect(duplicate.storage.uri).toBe(published.storage.uri);
    const modified = { ...artifact, signature: artifact.signature.slice(0, -4) + 'AAAA' };
    await expect(sink.publishCheckpoint(chainId, modified)).rejects.toThrow(/conflict/);

    const source = readFileSync(join(import.meta.dirname, '../src/audit/anchor/sinks.ts'), 'utf8');
    expect(source).not.toMatch(/DeleteObjectCommand|deleteObject\s*\(/);
  });
});
