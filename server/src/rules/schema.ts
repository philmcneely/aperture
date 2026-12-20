/**
 * Canonical rule IR validation. The sensor compiles strict YAML into this
 * JSON shape; the server accepts only validated IR and evaluates the same
 * semantics using shared contract fixtures.
 */
import { z } from 'zod';

export const RULE_FIELDS = [
  'eventId', 'sessionId', 'turnId', 'seq', 'ts', 'toolName', 'kind',
  'toolClass', 'input', 'targetHost', 'targetPath', 'riskSignals',
  'eventType', 'toolCallId', 'subAgentId', 'sourceType',
  'sourceRef.sourcePath', 'sourceRef.recordIndex', 'sourceRef.recordSha256',
  'confidence', 'commandDialect', 'decision', 'exitCode', 'durationMs',
  'diffSha256', 'diffBytes', 'machineId', 'agentId', 'userEmail',
  'shell.parsed', 'shell.parseFailed', 'shell.commandNames', 'shell.pipePairs',
  'shell.redirectTargets', 'shell.redirectWriteTargets', 'shell.wrapperNames',
  'shell.hasCommandSubstitution', 'shell.hasBackground',
] as const;
export type RuleField = typeof RULE_FIELDS[number];

export const RULE_OPERATORS = [
  'eq', 'ne', 'in', 'contains', 'startsWith', 'endsWith', 'matches',
  'hasAny', 'exists', 'gt', 'gte', 'lt', 'lte',
] as const;
export type RuleOperator = typeof RULE_OPERATORS[number];

export type Scalar = string | number | boolean;

export interface RuleCondition {
  all?: RuleCondition[];
  any?: RuleCondition[];
  not?: RuleCondition;
  field?: RuleField;
  op?: RuleOperator;
  value?: Scalar | Scalar[];
}

export interface RuleSequence {
  withinEvents?: number;
  within?: string;
  maxMatches: number;
  steps: RuleCondition[];
}

export interface Rule {
  schemaVersion: 1;
  id: string;
  version: string;
  title: string;
  description?: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  tags?: string[];
  enabled: boolean;
  enforce: boolean;
  denyMessage?: string;
  match?: RuleCondition;
  sequence?: RuleSequence;
}

const FIELD_KINDS: Record<RuleField, 'string' | 'number' | 'bool' | 'strings'> = {
  eventId: 'string', sessionId: 'string', turnId: 'string', seq: 'number',
  ts: 'string', toolName: 'string', kind: 'string', toolClass: 'string',
  input: 'string', targetHost: 'string', targetPath: 'string',
  riskSignals: 'strings', eventType: 'string', toolCallId: 'string',
  subAgentId: 'string', sourceType: 'string',
  'sourceRef.sourcePath': 'string', 'sourceRef.recordIndex': 'number',
  'sourceRef.recordSha256': 'string', confidence: 'string',
  commandDialect: 'string', decision: 'string', exitCode: 'number',
  durationMs: 'number', diffSha256: 'string', diffBytes: 'number',
  machineId: 'string', agentId: 'string', userEmail: 'string',
  'shell.parsed': 'bool', 'shell.parseFailed': 'bool',
  'shell.commandNames': 'strings', 'shell.pipePairs': 'strings',
  'shell.redirectTargets': 'strings', 'shell.redirectWriteTargets': 'strings',
  'shell.wrapperNames': 'strings', 'shell.hasCommandSubstitution': 'bool',
  'shell.hasBackground': 'bool',
};

const SEVERITIES = new Set(['info', 'low', 'medium', 'high', 'critical']);
const RULE_ID_RE = /^[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)*$/;
const VERSION_RE = /^[A-Za-z0-9._-]{1,32}$/;
const DURATION_RE = /^([1-9][0-9]{0,8})(ms|s|m|h)$/;

function isScalar(v: unknown): v is Scalar {
  return typeof v === 'string' || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v));
}

function scalarMatchesKind(kind: (typeof FIELD_KINDS)[RuleField], value: unknown): boolean {
  switch (kind) {
    case 'string': return typeof value === 'string';
    case 'number': return typeof value === 'number' && Number.isFinite(value);
    case 'bool': return typeof value === 'boolean';
    default: return false;
  }
}

export function compileSharedPattern(pattern: string): RegExp {
  if (pattern.startsWith('(?i)')) return new RegExp(pattern.slice(4), 'iu');
  return new RegExp(pattern, 'u');
}

function sharedPatternError(pattern: string): string | undefined {
  if (pattern.length === 0 || pattern.length > 512) return 'matches pattern must be 1..512 chars';
  let check = pattern;
  if (check.startsWith('(?i)')) {
    check = check.slice(4);
    if (check.length === 0) return 'regex has no expression after (?i)';
  }
  for (let i = 0; i + 1 < check.length; i++) {
    if (check[i] === '(' && check[i + 1] === '?' && check[i + 2] !== ':') {
      return "regex construct '(?' only supports leading '(?i)' and non-capturing '(?:'";
    }
  }
  if (/\\[pP]\{|\\(?:A|z|Z)|\\k<|\[\[:/.test(check)) {
    return 'regex uses syntax outside the shared subset';
  }
  if (/\\[1-9]/.test(check)) return 'regex backreferences are not supported';
  if (/[*+?]\+/.test(check)) return 'regex possessive quantifiers are not supported';
  try {
    compileSharedPattern(pattern);
  } catch {
    return 'invalid regex';
  }
  return undefined;
}

function validateCondition(c: RuleCondition, path: string, depth: number, state: { nodes: number }): string[] {
  const errors: string[] = [];
  if (depth > 8) return [`${path}: condition nesting depth max 8`];
  state.nodes++;
  if (state.nodes > 128) return [`${path}: condition node count max 128`];
  const branches: string[] = [];
  if (c.all !== undefined) {
    branches.push('all');
    if (!Array.isArray(c.all) || c.all.length < 1 || c.all.length > 32) {
      errors.push(`${path}.all: must contain 1..32 conditions`);
    } else {
      c.all.forEach((child, i) => errors.push(...validateCondition(child, `${path}.all[${i}]`, depth + 1, state)));
    }
  }
  if (c.any !== undefined) {
    branches.push('any');
    if (!Array.isArray(c.any) || c.any.length < 1 || c.any.length > 32) {
      errors.push(`${path}.any: must contain 1..32 conditions`);
    } else {
      c.any.forEach((child, i) => errors.push(...validateCondition(child, `${path}.any[${i}]`, depth + 1, state)));
    }
  }
  if (c.not !== undefined) {
    branches.push('not');
    errors.push(...validateCondition(c.not, `${path}.not`, depth + 1, state));
  }
  const leaf = c.field !== undefined || c.op !== undefined || c.value !== undefined;
  if (leaf) branches.push('leaf');
  if (branches.length !== 1) {
    errors.push(`${path}: exactly one of all, any, not, or field/op/value is required`);
  }
  if (!leaf) return errors;

  const kind = c.field ? FIELD_KINDS[c.field] : undefined;
  if (!c.field || kind === undefined) {
    errors.push(`${path}.field: unknown event field ${JSON.stringify(c.field)}`);
    return errors;
  }
  if (!c.op || !(RULE_OPERATORS as readonly string[]).includes(c.op)) {
    errors.push(`${path}.op: unknown operator ${JSON.stringify(c.op)}`);
    return errors;
  }
  const value = c.value;
  if (value === undefined) {
    errors.push(`${path}.value: required`);
    return errors;
  }
  switch (c.op) {
    case 'eq':
    case 'ne':
      if (!scalarMatchesKind(kind, value)) errors.push(`${path}.value: type does not match field ${c.field}`);
      break;
    case 'in':
      if (!Array.isArray(value) || value.length < 1 || value.length > 64 || !value.every((v) => isScalar(v) && scalarMatchesKind(kind, v))) {
        errors.push(`${path}.value: in requires 1..64 scalar values matching the field type`);
      }
      break;
    case 'contains':
      if ((kind !== 'string' && kind !== 'strings') || typeof value !== 'string') {
        errors.push(`${path}: contains requires a string field or string-array field and a string value`);
      }
      break;
    case 'startsWith':
    case 'endsWith':
    case 'matches':
      if (kind !== 'string' || typeof value !== 'string' || value.length === 0 || value.length > 512) {
        errors.push(`${path}: ${c.op} requires a string field and a 1..512 character string value`);
      } else if (c.op === 'matches') {
        const err = sharedPatternError(value);
        if (err) errors.push(`${path}.value: ${err}`);
      }
      break;
    case 'hasAny':
      if (kind !== 'strings' || !Array.isArray(value) || value.length < 1 || value.length > 64 || !value.every((v) => typeof v === 'string')) {
        errors.push(`${path}.value: hasAny requires a string-array field and 1..64 strings`);
      }
      break;
    case 'exists':
      if (typeof value !== 'boolean') errors.push(`${path}.value: exists requires boolean`);
      break;
    case 'gt':
    case 'gte':
    case 'lt':
    case 'lte':
      if (kind !== 'number' || typeof value !== 'number' || !Number.isFinite(value)) {
        errors.push(`${path}.value: ${c.op} requires a numeric field and number value`);
      }
      break;
  }
  return errors;
}

function validDuration(raw: string): boolean {
  const m = DURATION_RE.exec(raw);
  if (!m) return false;
  const n = Number(m[1]);
  const mult = m[2] === 'ms' ? 1 : m[2] === 's' ? 1000 : m[2] === 'm' ? 60_000 : 3_600_000;
  return n <= Math.floor(31_536_000_000 / mult);
}

const scalarSchema = z.union([
  z.string(),
  z.number().finite(),
  z.boolean(),
]);

const conditionSchema: z.ZodType<RuleCondition> = z.lazy(() =>
  z.object({
    all: z.array(conditionSchema).optional(),
    any: z.array(conditionSchema).optional(),
    not: conditionSchema.optional(),
    field: z.enum(RULE_FIELDS).optional(),
    op: z.enum(RULE_OPERATORS).optional(),
    value: z.union([scalarSchema, z.array(scalarSchema)]).optional(),
  }).strict().superRefine((value, ctx) => {
    const errors = validateCondition(value as RuleCondition, 'condition', 0, { nodes: 0 });
    for (const message of errors) ctx.addIssue({ code: 'custom', message });
  }),
) as unknown as z.ZodType<RuleCondition>;

const sequenceSchema = z.object({
  withinEvents: z.number().int().min(2).max(4096).optional(),
  within: z.string().min(1).max(64).optional(),
  maxMatches: z.number().int().min(1).max(16),
  steps: z.array(conditionSchema).min(2).max(8),
}).strict();

const baseRuleSchema = z.object({
  schemaVersion: z.literal(1),
  id: z.string().max(128),
  version: z.string().max(32),
  title: z.string().max(200),
  description: z.string().max(1000).optional(),
  severity: z.enum(['info', 'low', 'medium', 'high', 'critical']),
  tags: z.array(z.string().min(1).max(50)).max(20).optional(),
  enabled: z.boolean(),
  enforce: z.boolean(),
  denyMessage: z.string().max(512).optional(),
  match: conditionSchema.optional(),
  sequence: sequenceSchema.optional(),
}).strict();

export const RuleSchema: z.ZodType<Rule> = baseRuleSchema.superRefine((value, ctx) => {
  const r = value as Rule;
  const issue = (path: string, message: string): void => {
    ctx.addIssue({ code: 'custom', path: path ? [path] : [], message });
  };
  if (!RULE_ID_RE.test(r.id)) issue('id', 'must be dot-separated lowercase segments');
  if (!VERSION_RE.test(r.version)) issue('version', 'must be 1..32 chars [A-Za-z0-9._-]');
  if (r.title.trim() === '') issue('title', 'required');
  if (!SEVERITIES.has(r.severity)) issue('severity', 'invalid severity');
  if (r.denyMessage !== undefined && /[\u0000-\u001f\u007f]/.test(r.denyMessage)) {
    issue('denyMessage', 'must be a single control-free line');
  }
  if ((r.match === undefined) === (r.sequence === undefined)) {
    issue('', 'exactly one of match or sequence is required');
  }
  if (r.match !== undefined) {
    const errors = validateCondition(r.match, 'match', 0, { nodes: 0 });
    for (const message of errors) issue('match', message);
  }
  if (r.sequence !== undefined) {
    const s = r.sequence;
    if (s.withinEvents === undefined && s.within === undefined) {
      issue('sequence', 'set withinEvents, within, or both');
    }
    if (s.withinEvents !== undefined && s.withinEvents < s.steps.length) {
      issue('sequence.withinEvents', 'must be at least the number of steps');
    }
    if (s.within !== undefined && !validDuration(s.within)) {
      issue('sequence.within', 'must be <positive-int><ms|s|m|h> up to one year');
    }
  }
}) as unknown as z.ZodType<Rule>;

export function parseRule(input: unknown): Rule {
  return RuleSchema.parse(input);
}
