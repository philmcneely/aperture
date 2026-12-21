/** Structured/text server logging, redaction, and log-injection safety. */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createLogger } from '../src/observability/logger.js';

let outSpy: ReturnType<typeof vi.spyOn> | undefined;
let errSpy: ReturnType<typeof vi.spyOn> | undefined;
const out: string[] = [];
const err: string[] = [];

function capture(): void {
  out.length = 0;
  err.length = 0;
  outSpy = vi.spyOn(process.stdout, 'write').mockImplementation(((chunk: unknown) => { out.push(String(chunk)); return true; }) as typeof process.stdout.write);
  errSpy = vi.spyOn(process.stderr, 'write').mockImplementation(((chunk: unknown) => { err.push(String(chunk)); return true; }) as typeof process.stderr.write);
}

afterEach(() => {
  outSpy?.mockRestore();
  errSpy?.mockRestore();
  outSpy = undefined;
  errSpy = undefined;
});

describe('server logger', () => {
  it('emits one parseable JSON object per line with service/event/fields', () => {
    capture();
    const log = createLogger('json', 'test-svc');
    log.info('server.listening', { port: 8788, nested: { ok: true } });
    const row = JSON.parse(out.join('').trim()) as Record<string, unknown>;
    expect(row['service']).toBe('test-svc');
    expect(row['level']).toBe('info');
    expect(row['event']).toBe('server.listening');
    expect(row['port']).toBe(8788);
    expect(row['nested']).toEqual({ ok: true });
    expect(Number.isNaN(Date.parse(String(row['ts'])))).toBe(false);
    expect(err).toHaveLength(0);
  });

  it('redacts credential-shaped fields recursively and bounds errors', () => {
    capture();
    const log = createLogger('json');
    log.warn('config.warning', {
      apiToken: 'RAW_TOKEN_VALUE',
      nested: { privateSeed: 'RAW_SEED_VALUE', password: 'RAW_PASSWORD_VALUE' },
      err: new Error('something failed'),
    });
    const raw = err.join('');
    expect(raw).not.toContain('RAW_TOKEN_VALUE');
    expect(raw).not.toContain('RAW_SEED_VALUE');
    expect(raw).not.toContain('RAW_PASSWORD_VALUE');
    const row = JSON.parse(raw.trim()) as Record<string, unknown>;
    expect(row['level']).toBe('warn');
    expect(row['apiToken']).toBe('[redacted]');
    expect(row['nested']).toEqual({ privateSeed: '[redacted]', password: '[redacted]' });
    expect(row['err']).toEqual({ name: 'Error', message: 'something failed' });
    expect(out).toHaveLength(0);
  });

  it('escapes newlines in text mode to prevent forged log lines', () => {
    capture();
    const log = createLogger('text');
    log.info('test.event', { value: 'line1\nlevel=ERROR forged' });
    const raw = out.join('');
    expect(raw.trim().split('\n')).toHaveLength(1);
    expect(raw).toContain('line1\\nlevel=ERROR forged');
  });

  it('redacts raw-content-shaped fields (privacy canary)', () => {
    capture();
    const canary = `RAWCONTENT_CANARY_${process.pid}`;
    const log = createLogger('json');
    log.warn('privacy.canary', {
      rawPrompt: canary,
      transcript: canary,
      nested: { prompt: canary, rawContent: canary, content: canary, body: canary, messages: [canary] },
    });
    const raw = err.join('');
    expect(raw).not.toContain(canary);
    const row = JSON.parse(raw.trim()) as Record<string, unknown>;
    expect(row['rawPrompt']).toBe('[redacted]');
    expect(row['transcript']).toBe('[redacted]');
    expect(row['nested']).toEqual({
      prompt: '[redacted]', rawContent: '[redacted]', content: '[redacted]',
      body: '[redacted]', messages: '[redacted]',
    });
    expect(out).toHaveLength(0);
  });
});
