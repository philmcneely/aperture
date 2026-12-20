package rules

import (
	"bytes"
	"embed"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

//go:embed builtin/*.yaml
var builtinFS embed.FS

const maxRuleFileBytes = 1024 * 1024

// Catalog is the effective compiled rule set plus companion tests and
// provenance diagnostics (embedded built-ins vs verified signed bundle vs
// operator overlays).
type Catalog struct {
	Rules             []Rule
	Tests             []RuleTests
	Sources           map[string]string // rule ID -> source path (embedded:<file>, signed:<gen>, or disk path)
	Source            string            // embedded | signed
	Generation        int64             // signed bundle generation (0 for embedded)
	Digest            string            // signed bundle SHA-512 digest
	Signed            bool
	OperatorRuleCount int
}

type catalogEntry struct {
	rule    Rule
	source  string
	builtin bool
}

// LoadCatalog loads embedded rules unless noBuiltin is set, then overlays
// operator directories in argument order. Same-ID operator rules replace a
// built-in completely; duplicate operator IDs are errors.
func LoadCatalog(dirs []string, noBuiltin bool) (*Catalog, error) {
	if noBuiltin && len(dirs) == 0 {
		return nil, fmt.Errorf("--no-builtin-rules requires at least one --rules-dir")
	}
	entries := map[string]*catalogEntry{}
	tests := map[string]RuleTests{}
	testSources := map[string]string{}

	if !noBuiltin {
		names, err := fs.Glob(builtinFS, "builtin/*.yaml")
		if err != nil {
			return nil, err
		}
		sort.Strings(names)
		for _, name := range names {
			data, err := builtinFS.ReadFile(name)
			if err != nil {
				return nil, err
			}
			if strings.HasSuffix(name, "_tests.yaml") {
				tf, err := ParseRuleTests(data)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", name, err)
				}
				tests[tf.RuleID] = tf
				testSources[tf.RuleID] = "embedded:" + filepath.Base(name)
				continue
			}
			r, err := CompileRuleYAML(data)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			entries[r.ID] = &catalogEntry{rule: r, source: "embedded:" + filepath.Base(name), builtin: true}
		}
	}
	if err := overlayRuleDirs(entries, tests, testSources, dirs); err != nil {
		return nil, err
	}
	return finalizeCatalog(entries, tests, "embedded", 0, "", false)
}

// LoadCatalogFromBundle builds an effective catalog from a verified signed
// bundle and optionally overlays operator directories. Operator rules are
// local/detection-only; enforcement eligibility comes only from the signed
// bundle/policy path.
func LoadCatalogFromBundle(bundle *Bundle, dirs []string) (*Catalog, error) {
	if bundle == nil {
		return nil, fmt.Errorf("rule bundle required")
	}
	entries := map[string]*catalogEntry{}
	for _, r := range bundle.Rules {
		entries[r.ID] = &catalogEntry{rule: r, source: fmt.Sprintf("signed:generation-%d", bundle.Generation)}
	}
	tests := map[string]RuleTests{}
	testSources := map[string]string{}
	if err := overlayRuleDirs(entries, tests, testSources, dirs); err != nil {
		return nil, err
	}
	return finalizeCatalog(entries, tests, "signed", bundle.Generation, bundle.Digest, true)
}

func overlayRuleDirs(entries map[string]*catalogEntry, tests map[string]RuleTests, testSources map[string]string, dirs []string) error {
	seenFiles := map[string]bool{}
	for _, dir := range dirs {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			return fmt.Errorf("rules dir %q is not a readable directory", dir)
		}
		var ruleFiles, testFiles []string
		err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			name := d.Name()
			if d.IsDir() {
				if path != dir && strings.HasPrefix(name, ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasPrefix(name, ".") || d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() || !strings.HasSuffix(name, ".yaml") {
				return nil
			}
			abs, err := filepath.Abs(path)
			if err != nil {
				return err
			}
			if seenFiles[abs] {
				return nil
			}
			seenFiles[abs] = true
			if strings.HasSuffix(name, "_tests.yaml") {
				testFiles = append(testFiles, path)
			} else {
				ruleFiles = append(ruleFiles, path)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("walk rules dir %q: %w", dir, err)
		}
		sort.Strings(ruleFiles)
		sort.Strings(testFiles)
		for _, path := range ruleFiles {
			data, err := readBoundedFile(path)
			if err != nil {
				return err
			}
			r, err := CompileRuleYAML(data)
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			if existing, ok := entries[r.ID]; ok && !existing.builtin && !strings.HasPrefix(existing.source, "signed:") {
				return fmt.Errorf("duplicate operator rule id %q in %s and %s", r.ID, existing.source, path)
			}
			// An operator replacement drops built-in/signed companion tests.
			if existing, ok := entries[r.ID]; ok && (existing.builtin || strings.HasPrefix(existing.source, "signed:")) {
				delete(tests, r.ID)
				delete(testSources, r.ID)
			}
			entries[r.ID] = &catalogEntry{rule: r, source: path}
		}
		for _, path := range testFiles {
			data, err := readBoundedFile(path)
			if err != nil {
				return err
			}
			tf, err := ParseRuleTests(data)
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			if _, ok := entries[tf.RuleID]; !ok {
				return fmt.Errorf("%s: tests reference unknown rule id %q", path, tf.RuleID)
			}
			if _, dup := tests[tf.RuleID]; dup {
				return fmt.Errorf("%s: duplicate companion tests for %q (already %s)", path, tf.RuleID, testSources[tf.RuleID])
			}
			tests[tf.RuleID] = tf
			testSources[tf.RuleID] = path
		}
	}
	return nil
}

func finalizeCatalog(entries map[string]*catalogEntry, tests map[string]RuleTests, source string, generation int64, digest string, signed bool) (*Catalog, error) {
	ids := make([]string, 0, len(entries))
	for id := range entries {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	cat := &Catalog{
		Sources: map[string]string{}, Source: source, Generation: generation, Digest: digest, Signed: signed,
	}
	for _, id := range ids {
		entry := entries[id]
		cat.Rules = append(cat.Rules, entry.rule)
		cat.Sources[id] = entry.source
		if !strings.HasPrefix(entry.source, "embedded:") && !strings.HasPrefix(entry.source, "signed:") {
			cat.OperatorRuleCount++
		}
	}
	if cat.OperatorRuleCount > 0 && source == "embedded" {
		cat.Source = "embedded+operator"
	}
	testIDs := make([]string, 0, len(tests))
	for id := range tests {
		testIDs = append(testIDs, id)
	}
	sort.Strings(testIDs)
	for _, id := range testIDs {
		cat.Tests = append(cat.Tests, tests[id])
	}
	// Validate every effective rule compiles into one engine, including
	// disabled rules, and catch duplicate IDs before returning.
	if _, err := NewEngine(cat.Rules); err != nil {
		return nil, err
	}
	return cat, nil
}

func readBoundedFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	if info.Size() > maxRuleFileBytes {
		return nil, fmt.Errorf("%s: exceeds %d-byte rule file limit", path, maxRuleFileBytes)
	}
	return os.ReadFile(path)
}

// ParseRuleTests strictly decodes a companion test file.
func ParseRuleTests(data []byte) (RuleTests, error) {
	var tf RuleTests
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&tf); err != nil {
		if err == io.EOF {
			return RuleTests{}, fmt.Errorf("tests: empty document")
		}
		return RuleTests{}, fmt.Errorf("tests yaml: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return RuleTests{}, fmt.Errorf("tests yaml: multiple documents are not allowed")
	}
	if !ruleIDRe.MatchString(tf.RuleID) {
		return RuleTests{}, fmt.Errorf("tests ruleId: invalid id %q", tf.RuleID)
	}
	if len(tf.Cases) < 1 || len(tf.Cases) > 500 {
		return RuleTests{}, fmt.Errorf("tests %s: cases must contain 1..500 entries", tf.RuleID)
	}
	seen := map[string]bool{}
	for i, tc := range tf.Cases {
		if tc.Name == "" || len(tc.Name) > 200 {
			return RuleTests{}, fmt.Errorf("tests %s cases[%d]: name required, max 200", tf.RuleID, i)
		}
		if seen[tc.Name] {
			return RuleTests{}, fmt.Errorf("tests %s: duplicate case name %q", tf.RuleID, tc.Name)
		}
		seen[tc.Name] = true
		if tc.Expect != "match" && tc.Expect != "no_match" {
			return RuleTests{}, fmt.Errorf("tests %s case %q: expect must be match|no_match", tf.RuleID, tc.Name)
		}
		if len(tc.Events) < 1 || len(tc.Events) > 64 {
			return RuleTests{}, fmt.Errorf("tests %s case %q: events must contain 1..64 entries", tf.RuleID, tc.Name)
		}
		if err := validateTestEventFields(tc.Events); err != nil {
			return RuleTests{}, fmt.Errorf("tests %s case %q: %w", tf.RuleID, tc.Name, err)
		}
	}
	return tf, nil
}

func validateTestEventFields(events []map[string]any) error {
	for i, ev := range events {
		for key := range ev {
			if key == "sourceRef" {
				ref, ok := ev[key].(map[string]any)
				if !ok {
					return fmt.Errorf("events[%d].sourceRef must be an object", i)
				}
				for nested := range ref {
					if _, ok := eventFields["sourceRef."+nested]; !ok {
						return fmt.Errorf("events[%d].sourceRef: unknown field %q", i, nested)
					}
				}
				continue
			}
			if _, ok := eventFields[key]; !ok {
				return fmt.Errorf("events[%d]: unknown event field %q", i, key)
			}
		}
	}
	return nil
}

// EnabledRules returns effective enabled rules in ID order.
func (c *Catalog) EnabledRules() []Rule {
	var out []Rule
	for _, r := range c.Rules {
		if r.Enabled {
			out = append(out, r)
		}
	}
	return out
}

// Engine builds the evaluator for this catalog.
func (c *Catalog) Engine() (*Engine, error) {
	return NewEngine(c.Rules)
}

// RunCompanionTests evaluates all loaded companion test files.
func (c *Catalog) RunCompanionTests(engine *Engine) []TestResult {
	byID := map[string]RuleTests{}
	for _, tf := range c.Tests {
		byID[tf.RuleID] = tf
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	results := make([]TestResult, 0, len(ids))
	for _, id := range ids {
		tf := byID[id]
		res := TestResult{RuleID: id, Cases: len(tf.Cases), Passed: true}
		if _, ok := engine.Rule(id); !ok {
			res.Passed = false
			res.Failures = append(res.Failures, "rule not present in effective catalog")
			results = append(results, res)
			continue
		}
		for _, tc := range tf.Cases {
			matched, _ := engine.MatchStream(id, tc.Events)
			want := tc.Expect == "match"
			if matched != want {
				res.Passed = false
				res.Failures = append(res.Failures, fmt.Sprintf("case %q: expected %s, got %s", tc.Name, tc.Expect, boolExpect(matched)))
			}
		}
		results = append(results, res)
	}
	return results
}

func boolExpect(match bool) string {
	if match {
		return "match"
	}
	return "no_match"
}
