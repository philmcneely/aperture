package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/rules"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type ruleFlags struct {
	dirs      stringList
	noBuiltin bool
	jsonOut   bool
}

func (f *ruleFlags) bind(fs *flag.FlagSet) {
	fs.Var(&f.dirs, "rules-dir", "operator rules directory (repeatable)")
	fs.BoolVar(&f.noBuiltin, "no-builtin-rules", false, "load operator rules only")
	fs.BoolVar(&f.jsonOut, "json", false, "JSON output")
}

func (f *ruleFlags) load() (*rules.Catalog, *rules.Engine, error) {
	cat, err := rules.LoadCatalog(f.dirs, f.noBuiltin)
	if err != nil {
		return nil, nil, err
	}
	engine, err := cat.Engine()
	if err != nil {
		return nil, nil, err
	}
	return cat, engine, nil
}

func cmdRules(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("rules: check|list|test")
	}
	switch args[0] {
	case "check":
		return cmdRulesCheck(args[1:])
	case "list":
		return cmdRulesList(args[1:])
	case "test":
		return cmdRulesTest(args[1:])
	default:
		return fmt.Errorf("rules: unknown subcommand %q", args[0])
	}
}

func cmdRulesCheck(args []string) error {
	var rf ruleFlags
	fs := flag.NewFlagSet("rules check", flag.ContinueOnError)
	rf.bind(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cat, engine, err := rf.load()
	if err != nil {
		return err
	}
	results := cat.RunCompanionTests(engine)
	ok := true
	for _, res := range results {
		if !res.Passed {
			ok = false
		}
	}
	out := struct {
		Rules   int                `json:"rules"`
		Enabled int                `json:"enabled"`
		Tests   []rules.TestResult `json:"tests"`
		OK      bool               `json:"ok"`
	}{
		Rules: len(cat.Rules), Enabled: len(cat.EnabledRules()),
		Tests: results, OK: ok,
	}
	if rf.jsonOut {
		if err := emitJSON(out); err != nil {
			return err
		}
	} else {
		fmt.Printf("rules: %d effective (%d enabled), %d companion test file(s)\n", out.Rules, out.Enabled, len(results))
		for _, res := range results {
			status := "PASS"
			if !res.Passed {
				status = "FAIL"
			}
			fmt.Printf("  %s %s (%d cases)\n", status, res.RuleID, res.Cases)
			for _, failure := range res.Failures {
				fmt.Printf("       %s\n", failure)
			}
		}
	}
	if !ok {
		return fmt.Errorf("rules check: companion tests failed")
	}
	return nil
}

func cmdRulesList(args []string) error {
	var rf ruleFlags
	fs := flag.NewFlagSet("rules list", flag.ContinueOnError)
	rf.bind(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cat, _, err := rf.load()
	if err != nil {
		return err
	}
	enabled := cat.EnabledRules()
	if rf.jsonOut {
		return emitJSON(enabled)
	}
	for _, r := range enabled {
		kind := "match"
		if r.Sequence != nil {
			kind = fmt.Sprintf("sequence:%d", len(r.Sequence.Steps))
		}
		enforce := ""
		if r.Enforce {
			enforce = " enforce"
		}
		fmt.Printf("%-40s %-8s %-8s %s%s\n", r.ID, r.Version, r.Severity, kind, enforce)
	}
	return nil
}

type ruleTestCaseMatch struct {
	RuleID    string                `json:"ruleId"`
	Sequences []rules.SequenceMatch `json:"sequences,omitempty"`
}

func cmdRulesTest(args []string) error {
	var rf ruleFlags
	var expects stringList
	var fixture string
	var expectNone bool
	fs := flag.NewFlagSet("rules test", flag.ContinueOnError)
	rf.bind(fs)
	fs.StringVar(&fixture, "fixture", "", "NDJSON event fixture")
	fs.Var(&expects, "expect", "rule ID expected to match (repeatable)")
	fs.BoolVar(&expectNone, "expect-none", false, "assert no effective rule matches")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fixture == "" {
		return fmt.Errorf("rules test: --fixture is required")
	}
	if expectNone && len(expects) > 0 {
		return fmt.Errorf("rules test: --expect and --expect-none are mutually exclusive")
	}
	if !expectNone && len(expects) == 0 {
		return fmt.Errorf("rules test: --expect or --expect-none is required")
	}
	cat, engine, err := rf.load()
	if err != nil {
		return err
	}
	events, err := readEventFixture(fixture)
	if err != nil {
		return err
	}
	var matches []ruleTestCaseMatch
	matchedSet := map[string]bool{}
	for _, id := range engine.EnabledIDs() {
		ok, seqs := engine.MatchStream(id, events)
		if ok {
			matchedSet[id] = true
			matches = append(matches, ruleTestCaseMatch{RuleID: id, Sequences: seqs})
		}
	}
	ok := true
	if expectNone {
		ok = len(matches) == 0
	} else {
		for _, want := range expects {
			if _, exists := engine.Rule(want); !exists {
				return fmt.Errorf("rules test: unknown expected rule %q", want)
			}
			if !matchedSet[want] {
				ok = false
			}
		}
	}
	out := struct {
		Fixture string              `json:"fixture"`
		Rules   int                 `json:"effectiveRules"`
		Catalog int                 `json:"catalogRules"`
		Matches []ruleTestCaseMatch `json:"matches"`
		OK      bool                `json:"ok"`
	}{
		Fixture: fixture, Rules: len(engine.EnabledIDs()), Catalog: len(cat.Rules),
		Matches: matches, OK: ok,
	}
	if matches == nil {
		out.Matches = []ruleTestCaseMatch{}
	}
	if rf.jsonOut {
		if err := emitJSON(out); err != nil {
			return err
		}
	} else if ok {
		fmt.Printf("PASS %s: %d matched rule(s)\n", fixture, len(matches))
	} else {
		fmt.Printf("FAIL %s: expected match set not satisfied (%d matched)\n", fixture, len(matches))
	}
	if !ok {
		return fmt.Errorf("rules test: expectation failed")
	}
	return nil
}

func localObserveFindings(batch *contract.IngestBatch, dirs stringList, noBuiltin bool) ([]rules.LocalFinding, error) {
	cat, err := rules.LoadCatalog(dirs, noBuiltin)
	if err != nil {
		return nil, err
	}
	engine, err := cat.Engine()
	if err != nil {
		return nil, err
	}
	return rules.EvaluateBatch(engine, batch), nil
}

func readEventFixture(path string) ([]map[string]any, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("fixture: %w", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var events []map[string]any
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if len(events) >= 10_000 {
			return nil, fmt.Errorf("fixture: max 10000 event lines")
		}
		var ev map[string]any
		dec := json.NewDecoder(strings.NewReader(line))
		if err := dec.Decode(&ev); err != nil {
			return nil, fmt.Errorf("fixture line %d: invalid JSON object: %w", len(events)+1, err)
		}
		if ev == nil {
			return nil, fmt.Errorf("fixture line %d: must be a JSON object", len(events)+1)
		}
		events = append(events, ev)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("fixture: %w", err)
	}
	if len(events) == 0 {
		return nil, fmt.Errorf("fixture: no events")
	}
	return events, nil
}
