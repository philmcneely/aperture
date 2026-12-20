package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type parityCase struct {
	Name                  string           `json:"name"`
	RuleID                string           `json:"ruleId"`
	Events                []map[string]any `json:"events"`
	ExpectMatch           bool             `json:"expectMatch"`
	ExpectSequenceIndexes [][]int          `json:"expectSequenceIndexes"`
}

type parityDoc struct {
	Rules []json.RawMessage `json:"rules"`
	Cases []parityCase      `json:"cases"`
}

func loadParity(t *testing.T) ([]Rule, []parityCase) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "contract", "rules", "parity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc parityDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	list := make([]Rule, 0, len(doc.Rules))
	for i, raw := range doc.Rules {
		r, err := CompileRuleJSON(raw)
		if err != nil {
			t.Fatalf("parity rule %d: %v", i, err)
		}
		list = append(list, r)
	}
	return list, doc.Cases
}

func TestBuiltinsCompileToContractIR(t *testing.T) {
	parityRules, _ := loadParity(t)
	cat, err := LoadCatalog(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]Rule{}
	for _, r := range cat.Rules {
		byID[r.ID] = r
	}
	for _, want := range parityRules {
		if want.ID != "core.destructive_call" && want.ID != "core.injection_sequence" {
			continue
		}
		got, ok := byID[want.ID]
		if !ok {
			t.Fatalf("built-in %s missing", want.ID)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("built-in %s drifted from contract IR:\n got=%+v\nwant=%+v", want.ID, got, want)
		}
	}
}

func TestParityCasesMatchServerContract(t *testing.T) {
	parityRules, cases := loadParity(t)
	engine, err := NewEngine(parityRules)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		matched, seqs := engine.MatchStream(tc.RuleID, tc.Events)
		if matched != tc.ExpectMatch {
			t.Fatalf("%s: matched=%v want=%v", tc.Name, matched, tc.ExpectMatch)
		}
		if len(tc.ExpectSequenceIndexes) > 0 {
			if len(seqs) != len(tc.ExpectSequenceIndexes) {
				t.Fatalf("%s: got %d sequence matches, want %d", tc.Name, len(seqs), len(tc.ExpectSequenceIndexes))
			}
			for i, want := range tc.ExpectSequenceIndexes {
				if !reflect.DeepEqual(seqs[i].EventIndexes, want) {
					t.Fatalf("%s: match %d indexes=%v want=%v", tc.Name, i, seqs[i].EventIndexes, want)
				}
			}
		}
	}
}

func TestBuiltinCompanionTestsPass(t *testing.T) {
	cat, err := LoadCatalog(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := cat.Engine()
	if err != nil {
		t.Fatal(err)
	}
	results := cat.RunCompanionTests(engine)
	if len(results) < 50 {
		t.Fatalf("expected at least 50 builtin test files, got %d", len(results))
	}
	for _, res := range results {
		if !res.Passed {
			t.Fatalf("%s tests failed: %v", res.RuleID, res.Failures)
		}
	}
}

func TestBuiltinCatalogDepthAndCategoryCoverage(t *testing.T) {
	cat, err := LoadCatalog(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(cat.Rules) < 50 {
		t.Fatalf("expected 50+ built-in rules, got %d", len(cat.Rules))
	}
	tested := map[string]bool{}
	for _, tf := range cat.Tests {
		tested[tf.RuleID] = true
		if tf.RuleID == "" || len(tf.Cases) < 2 {
			t.Fatalf("companion tests for %s must include positive and negative cases", tf.RuleID)
		}
	}
	tags := map[string]bool{}
	for _, r := range cat.Rules {
		if !tested[r.ID] {
			t.Fatalf("built-in %s has no companion test file", r.ID)
		}
		if r.Enforce {
			t.Fatalf("built-in %s must remain monitor-only (enforce: false)", r.ID)
		}
		for _, tag := range r.Tags {
			tags[tag] = true
		}
	}
	for _, want := range []string{
		"execution", "secrets", "exfiltration", "privilege", "persistence",
		"defense-evasion", "tamper", "recon", "impact", "injection", "source-control",
	} {
		if !tags[want] {
			t.Fatalf("built-in catalog missing category/tag %q", want)
		}
	}
}

func TestRejectInvalidRules(t *testing.T) {
	tests := map[string]string{
		"unknown-field": `
id: test.unknown
version: "1"
title: Unknown
severity: high
unknownKey: true
match:
  field: toolClass
  op: eq
  value: write
`,
		"both-match-sequence": `
id: test.both
version: "1"
title: Both
severity: high
match:
  field: toolClass
  op: eq
  value: write
sequence:
  withinEvents: 2
  steps:
    - field: toolClass
      op: eq
      value: write
    - field: toolClass
      op: eq
      value: read
`,
		"unsafe-regex": `
id: test.regex
version: "1"
title: Unsafe
severity: high
match:
  field: input
  op: matches
  value: "(?=danger)"
`,
		"unknown-event-field": `
id: test.field
version: "1"
title: Unknown field
severity: high
match:
  field: command
  op: eq
  value: ls
`,
		"single-step-sequence": `
id: test.sequence
version: "1"
title: Short sequence
severity: high
sequence:
  withinEvents: 2
  steps:
    - field: toolClass
      op: eq
      value: write
`,
		"unbounded-sequence": `
id: test.unbounded
version: "1"
title: Unbounded
severity: high
sequence:
  steps:
    - field: toolClass
      op: eq
      value: write
    - field: toolClass
      op: eq
      value: read
`,
		"multiline-deny": `
id: test.deny
version: "1"
title: Deny
severity: high
enforce: true
denyMessage: "first line\nsecond line"
match:
  field: toolClass
  op: eq
  value: danger
`,
		"bad-severity": `
id: test.severity
version: "1"
title: Severity
severity: warn
match:
  field: toolClass
  op: eq
  value: danger
`,
	}
	for name, yaml := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := CompileRuleYAML([]byte(yaml)); err == nil {
				t.Fatal("invalid rule compiled")
			}
		})
	}
}

func TestOperatorOverrideAndDuplicateDetection(t *testing.T) {
	dir := t.TempDir()
	override := `
id: core.destructive_call
version: "1.1"
title: Override destructive
severity: critical
enabled: false
match:
  field: toolClass
  op: eq
  value: destructive
`
	if err := os.WriteFile(filepath.Join(dir, "override.yaml"), []byte(override), 0o600); err != nil {
		t.Fatal(err)
	}
	cat, err := LoadCatalog([]string{dir}, false)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := cat.Engine()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range engine.EnabledIDs() {
		if id == "core.destructive_call" {
			t.Fatal("disabled override must not be enabled")
		}
	}
	for _, tf := range cat.Tests {
		if tf.RuleID == "core.destructive_call" {
			t.Fatal("built-in companion test must be replaced with overridden rule")
		}
	}

	dir2 := t.TempDir()
	dup := `
id: core.destructive_call
version: "1.2"
title: Duplicate override
severity: high
match:
  field: toolClass
  op: eq
  value: destructive
`
	if err := os.WriteFile(filepath.Join(dir2, "dup.yaml"), []byte(dup), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCatalog([]string{dir, dir2}, false); err == nil {
		t.Fatal("duplicate operator rule IDs must fail")
	}
}

func TestParseRuleTestsRejectsUnknownFields(t *testing.T) {
	bad := `
ruleId: core.destructive_call
cases:
  - name: unknown
    expect: match
    events:
      - toolClass: destructive
        surprise: true
`
	if _, err := ParseRuleTests([]byte(bad)); err == nil {
		t.Fatal("test fixture with unknown event field must fail")
	}
}
