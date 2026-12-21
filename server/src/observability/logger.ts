/**
 * Tiny structured logger for server lifecycle events. Default text keeps
 * local output familiar; APERTURE_LOG_FORMAT=json emits one JSON object
 * per line with timestamp, level, service, event, and bounded fields.
 *
 * Safety: credential-shaped field names are redacted recursively, Error
 * objects serialize as name/message (no unbounded stack), and text values
 * have line breaks escaped so log injection cannot forge text lines.
 */
export type LogFormat = 'text' | 'json';
export type LogLevel = 'info' | 'warn' | 'error';
export interface LogFields {
  [key: string]: unknown;
}
export interface Logger {
  info(event: string, fields?: LogFields): void;
  warn(event: string, fields?: LogFields): void;
  error(event: string, fields?: LogFields): void;
}

/** Credential- and raw-content-shaped keys are redacted recursively. */
const secretKey = /token|password|secret|seed|private.?key|authorization|credential|prompt|transcript|content|messages?|body/i;

function redact(value: unknown, depth = 0): unknown {
  if (depth > 6) return '[truncated]';
  if (value instanceof Error) return { name: value.name, message: value.message.slice(0, 1000) };
  if (typeof value === 'string') return value.length > 2000 ? `${value.slice(0, 2000)}…[truncated]` : value;
  if (typeof value === 'bigint') return value.toString();
  if (Array.isArray(value)) return value.slice(0, 50).map((v) => redact(v, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = secretKey.test(k) ? '[redacted]' : redact(v, depth + 1);
    }
    return out;
  }
  return value;
}

function textValue(value: unknown): string {
  const v = redact(value);
  const s = typeof v === 'string' ? v : typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v);
  return s.replace(/[\r\n]/g, '\\n');
}

export function createLogger(format: LogFormat = 'text', service = 'aperture-server'): Logger {
  const emit = (level: LogLevel, event: string, fields: LogFields = {}): void => {
    const clean = redact(fields, 1) as LogFields;
    const stream = level === 'info' ? process.stdout : process.stderr;
    if (format === 'json') {
      stream.write(`${JSON.stringify({ ts: new Date().toISOString(), level, service, event, ...clean })}\n`);
      return;
    }
    const suffix = Object.entries(clean).map(([k, v]) => `${k}=${textValue(v)}`).join(' ');
    stream.write(`[${new Date().toISOString()}] ${level.toUpperCase()} ${event}${suffix ? ` ${suffix}` : ''}\n`);
  };
  return {
    info: (event, fields) => emit('info', event, fields),
    warn: (event, fields) => emit('warn', event, fields),
    error: (event, fields) => emit('error', event, fields),
  };
}
