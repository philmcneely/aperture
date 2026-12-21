package rules

import (
	"encoding/json"
	"os"
	"testing"
)

func FuzzCompileRuleYAML(f *testing.F) {
	if seed, err := os.ReadFile("builtin/read_private_key.yaml"); err == nil {
		f.Add(seed)
	}
	f.Add([]byte(`id: fuzz.rule
version: "1.0"
title: Fuzz rule
severity: high
enabled: true
match:
  field: toolClass
  op: eq
  value: write
`))
	f.Add([]byte(`id: fuzz.rule
version: "1.0"
title: Fuzz rule
severity: high
match:
  all:
    - field: toolClass
      op: matches
      value: '^(a+)+$'
`))
	f.Add([]byte("not: [valid: yaml"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		rule, err := CompileRuleYAML(data)
		if err != nil {
			return
		}
		if err := ValidateRule(&rule); err != nil {
			t.Fatalf("compiled rule failed validation: %v", err)
		}
		ir, err := json.Marshal(rule)
		if err != nil {
			t.Fatalf("compiled rule did not marshal: %v", err)
		}
		round, err := CompileRuleJSON(ir)
		if err != nil {
			t.Fatalf("compiled IR failed round trip: %v", err)
		}
		if round.ID != rule.ID || round.Version != rule.Version {
			t.Fatalf("round trip drifted: %q@%s != %q@%s", round.ID, round.Version, rule.ID, rule.Version)
		}
	})
}

func FuzzCompileRuleJSON(f *testing.F) {
	valid := []byte(`{
		"id":"fuzz.json",
		"version":"1.0",
		"title":"Fuzz JSON rule",
		"severity":"medium",
		"match":{"field":"toolClass","op":"eq","value":"write"}
	}`)
	f.Add(valid)
	f.Add([]byte(`{"id":"x","extra":true}`))
	f.Add([]byte(`{"id":`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, data []byte) {
		rule, err := CompileRuleJSON(data)
		if err != nil {
			return
		}
		if err := ValidateRule(&rule); err != nil {
			t.Fatalf("compiled JSON rule failed validation: %v", err)
		}
	})
}

func FuzzParseRuleTests(f *testing.F) {
	if seed, err := os.ReadFile("builtin/read_private_key_tests.yaml"); err == nil {
		f.Add(seed)
	}
	f.Add([]byte(`ruleId: fuzz.rule
cases:
  - name: no-match
    expect: no_match
    events:
      - toolClass: read
`))
	f.Add([]byte("ruleId: bad id\ncases: []\n"))
	f.Add([]byte("ruleId: [unterminated"))
	f.Fuzz(func(t *testing.T, data []byte) {
		tests, err := ParseRuleTests(data)
		if err != nil {
			return
		}
		if len(tests.Cases) < 1 || len(tests.Cases) > 500 {
			t.Fatalf("parsed test case count out of bounds: %d", len(tests.Cases))
		}
		for i, tc := range tests.Cases {
			if len(tc.Events) < 1 || len(tc.Events) > 64 {
				t.Fatalf("case %d event count out of bounds: %d", i, len(tc.Events))
			}
		}
	})
}
