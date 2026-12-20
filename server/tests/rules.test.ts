/** Canonical rule IR validation and shared Go/TS evaluation parity. */
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { RuleEngine } from '../src/rules/evaluate.js';
import { RuleSchema } from '../src/rules/schema.js';

interface ParityCase {
  name: string;
  ruleId: string;
  events: Record<string, unknown>[];
  expectMatch: boolean;
  expectSequenceIndexes?: number[][];
}

const doc = JSON.parse(
  readFileSync(join(import.meta.dirname, '../../contract/rules/parity.json'), 'utf8'),
) as { rules: Record<string, unknown>[]; cases: ParityCase[] };

describe('canonical rule IR', () => {
  it('accepts the shared fixture rules and evaluates every parity case', () => {
    for (const rule of doc.rules) expect(RuleSchema.safeParse(rule).success).toBe(true);
    const engine = new RuleEngine(doc.rules);
    expect(engine.listEnabledIds()).toEqual([
      'core.destructive_call',
      'core.injection_sequence',
      'test.operator_matrix',
      'test.sequence_window',
      'test.shell_parse_failed',
      'test.shell_powershell',
      'test.shell_projection',
    ]);
    for (const tc of doc.cases) {
      const result = engine.matchStream(tc.ruleId, tc.events);
      expect(result.matched, tc.name).toBe(tc.expectMatch);
      if (tc.expectSequenceIndexes) {
        expect(result.sequences.map((s) => s.eventIndexes), tc.name).toEqual(tc.expectSequenceIndexes);
      }
    }
  });

  it('rejects unknown fields, unsafe regex, unbound sequences, and control deny messages', () => {
    const base = structuredClone(doc.rules[2]!) as {
      match: { all: { field?: string; op?: string; value?: unknown }[] };
      sequence?: unknown;
      denyMessage?: string;
    };
    const unknownField = structuredClone(base);
    unknownField.match.all[0]!.field = 'command';
    expect(RuleSchema.safeParse(unknownField).success).toBe(false);

    const unsafeRegex = structuredClone(base);
    const matchCondition = unsafeRegex.match.all.find((c) => c.op === 'matches');
    if (!matchCondition) throw new Error('fixture missing matches condition');
    matchCondition.value = '(?=danger)';
    expect(RuleSchema.safeParse(unsafeRegex).success).toBe(false);

    const noWindow = structuredClone(doc.rules[3]!) as {
      sequence: { withinEvents?: number; within?: string };
    };
    delete noWindow.sequence.withinEvents;
    delete noWindow.sequence.within;
    expect(RuleSchema.safeParse(noWindow).success).toBe(false);

    const multiline = structuredClone(doc.rules[0]!) as { denyMessage?: string };
    multiline.denyMessage = 'first\nsecond';
    expect(RuleSchema.safeParse(multiline).success).toBe(false);
  });

  it('rejects duplicate rule IDs and never matches disabled rules', () => {
    expect(() => new RuleEngine([doc.rules[0], doc.rules[0]])).toThrow(/duplicate rule id/);
    const disabled = structuredClone(doc.rules[0]!) as { enabled: boolean };
    disabled.enabled = false;
    const engine = new RuleEngine([disabled]);
    expect(engine.matchStream('core.destructive_call', [{ toolClass: 'destructive' }])).toEqual({
      matched: false,
      sequences: [],
    });
  });
});
