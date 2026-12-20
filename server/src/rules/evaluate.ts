/**
 * Server-side evaluation of canonical rule IR. Semantics intentionally
 * mirror the sensor's Go evaluator and are enforced by shared fixtures.
 */
import { RuleSchema, compileSharedPattern } from './schema.js';
import type { Rule, RuleCondition, RuleField } from './schema.js';
import { shellFieldValue } from './shell.js';

export interface SequenceMatch {
  ruleId: string;
  eventIndexes: number[];
}

export interface StreamMatch {
  matched: boolean;
  sequences: SequenceMatch[];
}

type EventView = Record<string, unknown>;
type Scalar = string | number | boolean;

function isScalar(value: unknown): value is Scalar {
  return typeof value === 'string' || typeof value === 'boolean' ||
    (typeof value === 'number' && Number.isFinite(value));
}

function scalarArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function equalScalar(a: unknown, b: unknown): boolean {
  if (typeof a === 'string') return typeof b === 'string' && a === b;
  if (typeof a === 'boolean') return typeof b === 'boolean' && a === b;
  if (typeof a === 'number') return typeof b === 'number' && a === b;
  return false;
}

function lookupField(event: EventView, field: string): { value?: unknown; exists: boolean } {
  if (field.startsWith('shell.')) return shellFieldValue(event, field);
  if (field.startsWith('sourceRef.')) {
    const ref = event['sourceRef'];
    if (!ref || typeof ref !== 'object' || Array.isArray(ref)) return { exists: false };
    const value = (ref as Record<string, unknown>)[field.slice('sourceRef.'.length)];
    if (value === undefined || value === null) return { exists: false };
    return { value, exists: true };
  }
  const value = event[field];
  if (value === undefined || value === null) return { exists: false };
  return { value, exists: true };
}

function parseMs(raw: string): number {
  const match = /^([1-9][0-9]{0,8})(ms|s|m|h)$/.exec(raw);
  if (!match) return 0;
  const n = Number(match[1]);
  const mult = match[2] === 'ms' ? 1 : match[2] === 's' ? 1000 : match[2] === 'm' ? 60_000 : 3_600_000;
  return n * mult;
}

function withinTime(first: EventView, last: EventView, ms: number): boolean {
  if (ms <= 0) return true;
  const aRaw = first['ts'];
  const bRaw = last['ts'];
  if (typeof aRaw !== 'string' || typeof bRaw !== 'string') return false;
  const a = Date.parse(aRaw);
  const b = Date.parse(bRaw);
  if (!Number.isFinite(a) || !Number.isFinite(b) || b < a) return false;
  return b - a <= ms;
}

export class RuleEngine {
  private readonly rules = new Map<string, Rule>();
  private readonly regex = new Map<string, RegExp>();
  private readonly enabledIds: string[] = [];

  constructor(input: readonly unknown[]) {
    for (const raw of input) {
      const rule = RuleSchema.parse(raw);
      if (this.rules.has(rule.id)) throw new Error(`duplicate rule id ${JSON.stringify(rule.id)}`);
      this.rules.set(rule.id, rule);
      if (rule.enabled) this.enabledIds.push(rule.id);
      this.cachePatterns(rule);
    }
    this.enabledIds.sort();
  }

  listEnabledIds(): string[] {
    return [...this.enabledIds];
  }

  getRule(id: string): Rule | undefined {
    return this.rules.get(id);
  }

  private cachePatterns(rule: Rule): void {
    const walk = (condition: RuleCondition | undefined): void => {
      if (!condition) return;
      condition.all?.forEach(walk);
      condition.any?.forEach(walk);
      walk(condition.not);
      if (condition.op === 'matches' && typeof condition.value === 'string' && !this.regex.has(condition.value)) {
        this.regex.set(condition.value, compileSharedPattern(condition.value));
      }
    };
    walk(rule.match);
    rule.sequence?.steps.forEach(walk);
  }

  matchEvent(ruleId: string, event: EventView): boolean {
    const rule = this.rules.get(ruleId);
    if (!rule?.enabled || !rule.match) return false;
    return this.evalCondition(rule.match, event);
  }

  private evalCondition(condition: RuleCondition, event: EventView): boolean {
    if (condition.all !== undefined) return condition.all.every((c) => this.evalCondition(c, event));
    if (condition.any !== undefined) return condition.any.some((c) => this.evalCondition(c, event));
    if (condition.not !== undefined) return !this.evalCondition(condition.not, event);
    if (!condition.field || !condition.op) return false;
    const got = lookupField(event, condition.field as RuleField);
    const expected = condition.value;
    switch (condition.op) {
      case 'exists':
        return got.exists === Boolean(expected);
      case 'eq':
        return got.exists && equalScalar(got.value, expected);
      case 'ne':
        return got.exists && !equalScalar(got.value, expected);
      case 'in': {
        if (!got.exists) return false;
        const values = scalarArray(expected);
        return values.some((want) => isScalar(want) && equalScalar(got.value, want));
      }
      case 'contains': {
        if (!got.exists || typeof expected !== 'string') return false;
        if (typeof got.value === 'string') return got.value.includes(expected);
        if (Array.isArray(got.value)) return got.value.some((v) => typeof v === 'string' && v === expected);
        return false;
      }
      case 'startsWith':
      case 'endsWith': {
        if (!got.exists || typeof got.value !== 'string' || typeof expected !== 'string') return false;
        return condition.op === 'startsWith' ? got.value.startsWith(expected) : got.value.endsWith(expected);
      }
      case 'matches': {
        if (!got.exists || typeof got.value !== 'string' || typeof expected !== 'string') return false;
        const re = this.regex.get(expected);
        return re ? re.test(got.value) : false;
      }
      case 'hasAny': {
        if (!got.exists) return false;
        const actual = new Set(scalarArray(got.value).filter((v): v is string => typeof v === 'string'));
        return scalarArray(expected).some((v) => typeof v === 'string' && actual.has(v));
      }
      case 'gt':
      case 'gte':
      case 'lt':
      case 'lte': {
        if (!got.exists || typeof got.value !== 'number' || typeof expected !== 'number') return false;
        if (condition.op === 'gt') return got.value > expected;
        if (condition.op === 'gte') return got.value >= expected;
        if (condition.op === 'lt') return got.value < expected;
        return got.value <= expected;
      }
      default:
        return false;
    }
  }

  matchSequence(rule: Rule, events: EventView[]): SequenceMatch[] {
    if (!rule.enabled || !rule.sequence) return [];
    const seq = rule.sequence;
    const steps = seq.steps;
    const maxMatches = seq.maxMatches || 1;
    const withinMs = seq.within ? parseMs(seq.within) : 0;
    const out: SequenceMatch[] = [];
    for (let start = 0; start < events.length && out.length < maxMatches; start++) {
      if (!this.evalCondition(steps[0]!, events[start]!)) continue;
      const indexes = [start];
      let cursor = start + 1;
      let complete = true;
      for (let step = 1; step < steps.length; step++) {
        let limit = events.length;
        if (seq.withinEvents) limit = Math.min(limit, start + seq.withinEvents);
        let found = -1;
        for (let i = cursor; i < limit; i++) {
          if (withinMs > 0 && !withinTime(events[start]!, events[i]!, withinMs)) continue;
          if (this.evalCondition(steps[step]!, events[i]!)) {
            found = i;
            break;
          }
        }
        if (found < 0) {
          complete = false;
          break;
        }
        indexes.push(found);
        cursor = found + 1;
      }
      if (complete) {
        out.push({ ruleId: rule.id, eventIndexes: indexes });
        start = indexes[indexes.length - 1]!;
      }
    }
    return out;
  }

  matchStream(ruleId: string, events: EventView[]): StreamMatch {
    const rule = this.rules.get(ruleId);
    if (!rule?.enabled) return { matched: false, sequences: [] };
    if (rule.sequence) {
      const sequences = this.matchSequence(rule, events);
      return { matched: sequences.length > 0, sequences };
    }
    return { matched: events.some((event) => this.evalCondition(rule.match!, event)), sequences: [] };
  }
}

export function ruleEventView(row: Record<string, unknown>): EventView {
  return row;
}
