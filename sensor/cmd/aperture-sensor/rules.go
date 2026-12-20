package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/rules"
	"github.com/aperture-security/aperture/sensor/state"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type ruleFlags struct {
	dirs          stringList
	noBuiltin     bool
	bundleFile    string
	publicKeyFile string
	jsonOut       bool
}

func (f *ruleFlags) bind(fs *flag.FlagSet) {
	fs.Var(&f.dirs, "rules-dir", "operator rules directory (repeatable)")
	fs.BoolVar(&f.noBuiltin, "no-builtin-rules", false, "load operator rules only")
	fs.StringVar(&f.bundleFile, "bundle", "", "signed rule bundle file (default: synced ~/.aperture/rules/catalog.json when present)")
	fs.StringVar(&f.publicKeyFile, "public-key", "", "trusted ML-DSA-65 public key file for signed bundles (default embedded policy key)")
	fs.BoolVar(&f.jsonOut, "json", false, "JSON output")
}

func syncedRuleBundlePath() string {
	return filepath.Join(stateDir(), "rules", "catalog.json")
}

func trustedRulesPublicKey(publicKeyFile string) ([]byte, error) {
	if publicKeyFile != "" {
		return loadCasePublicKey(publicKeyFile)
	}
	return loadPolicyPub()
}

// effectiveCatalog loads the effective detection catalog: a synced/explicit
// signed bundle when present (verified against the trusted key), otherwise
// embedded built-ins, with operator directories overlaid. Operator rules are
// local/detection-only; enforcement eligibility requires a signed bundle +
// signed policy/hook path.
func effectiveCatalog(dirs stringList, noBuiltin bool, bundleFile, publicKeyFile string) (*rules.Catalog, error) {
	if noBuiltin && bundleFile != "" {
		return nil, fmt.Errorf("--no-builtin-rules cannot be combined with --bundle")
	}
	if !noBuiltin {
		if bundleFile == "" {
			if info, err := os.Lstat(syncedRuleBundlePath()); err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
				bundleFile = syncedRuleBundlePath()
			}
		}
		if bundleFile != "" {
			pub, err := trustedRulesPublicKey(publicKeyFile)
			if err != nil {
				return nil, fmt.Errorf("rules trusted public key: %w", err)
			}
			bundle, _, err := rules.LoadBundleFile(bundleFile, pub)
			if err != nil {
				return nil, fmt.Errorf("rules bundle %s: %w", bundleFile, err)
			}
			return rules.LoadCatalogFromBundle(bundle, dirs)
		}
	}
	return rules.LoadCatalog(dirs, noBuiltin)
}

func (f *ruleFlags) load() (*rules.Catalog, *rules.Engine, error) {
	cat, err := effectiveCatalog(f.dirs, f.noBuiltin, f.bundleFile, f.publicKeyFile)
	if err != nil {
		return nil, nil, err
	}
	engine, err := cat.Engine()
	if err != nil {
		return nil, nil, err
	}
	return cat, engine, nil
}

type catalogDiagnostics struct {
	Source               string `json:"source"`
	Signed               bool   `json:"signed"`
	Generation           int64  `json:"generation,omitempty"`
	Digest               string `json:"digest,omitempty"`
	OperatorRules        int    `json:"operatorRules"`
	RuleCount            int    `json:"ruleCount"`
	Enabled              int    `json:"enabled"`
	EnforceFlagged       int    `json:"enforceFlagged"`
	CompanionTests       int    `json:"companionTests"`
	EffectiveEnforcement string `json:"effectiveEnforcement"`
}

func describeCatalog(cat *rules.Catalog) catalogDiagnostics {
	enforce := 0
	for _, r := range cat.Rules {
		if r.Enforce {
			enforce++
		}
	}
	eff := "observe-only (embedded built-ins)"
	if cat.Signed {
		eff = "signed-bundle-verified (enforcement still requires signed policy + local hook)"
	} else if cat.OperatorRuleCount > 0 {
		eff = "observe-only (operator/local rules are detection-only)"
	}
	return catalogDiagnostics{
		Source: cat.Source, Signed: cat.Signed, Generation: cat.Generation, Digest: cat.Digest,
		OperatorRules: cat.OperatorRuleCount, RuleCount: len(cat.Rules),
		Enabled: len(cat.EnabledRules()), EnforceFlagged: enforce,
		CompanionTests: len(cat.Tests), EffectiveEnforcement: eff,
	}
}

func cmdRules(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("rules: check|list|test|sync")
	}
	switch args[0] {
	case "check":
		return cmdRulesCheck(args[1:])
	case "list":
		return cmdRulesList(args[1:])
	case "test":
		return cmdRulesTest(args[1:])
	case "sync":
		return cmdRulesSync(args[1:])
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
	diag := describeCatalog(cat)
	out := struct {
		Rules   int                `json:"rules"`
		Enabled int                `json:"enabled"`
		Tests   []rules.TestResult `json:"tests"`
		OK      bool               `json:"ok"`
		Catalog catalogDiagnostics `json:"catalog"`
	}{
		Rules: len(cat.Rules), Enabled: len(cat.EnabledRules()),
		Tests: results, OK: ok, Catalog: diag,
	}
	if rf.jsonOut {
		if err := emitJSON(out); err != nil {
			return err
		}
	} else {
		fmt.Printf("catalog: source=%s signed=%v generation=%d digest=%s operator=%d enforcement=%s\n",
			diag.Source, diag.Signed, diag.Generation, shortDigest(diag.Digest), diag.OperatorRules, diag.EffectiveEnforcement)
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

func cmdRulesSync(args []string) error {
	fs := flag.NewFlagSet("rules sync", flag.ContinueOnError)
	server := fs.String("server", os.Getenv("APERTURE_SERVER_URL"), "Aperture server URL")
	token := fs.String("token", os.Getenv("APERTURE_TOKEN"), "sensor bearer token")
	publicKeyFile := fs.String("public-key", "", "trusted ML-DSA-65 public key file (default embedded policy key)")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*server) == "" || strings.TrimSpace(*token) == "" {
		return fmt.Errorf("rules sync: server URL and token required (APERTURE_SERVER_URL / APERTURE_TOKEN)")
	}
	pub, err := trustedRulesPublicKey(*publicKeyFile)
	if err != nil {
		return fmt.Errorf("rules sync: trusted public key: %w", err)
	}
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(*server, "/")+"/api/v1/rules/catalog/bundle", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+*token)
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("rules sync: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, rules.MaxBundleBytes+1))
	if err != nil {
		return fmt.Errorf("rules sync: read response: %w", err)
	}
	type syncResult struct {
		Synced     bool   `json:"synced"`
		Changed    bool   `json:"changed"`
		Generation int64  `json:"generation,omitempty"`
		Digest     string `json:"digest,omitempty"`
		Rules      int    `json:"rules,omitempty"`
		Enabled    int    `json:"enabled,omitempty"`
		Path       string `json:"path,omitempty"`
		Reason     string `json:"reason,omitempty"`
	}
	if resp.StatusCode == http.StatusNotFound {
		out := syncResult{Synced: false, Reason: "no active rule catalog published; embedded built-ins remain effective"}
		if *jsonOut {
			return emitJSON(out)
		}
		fmt.Println(out.Reason)
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("rules sync: server %d", resp.StatusCode)
	}
	if len(body) > rules.MaxBundleBytes {
		return fmt.Errorf("rules sync: bundle exceeds %d-byte limit", rules.MaxBundleBytes)
	}
	bundle, err := rules.ParseBundle(body, pub)
	if err != nil {
		return fmt.Errorf("rules sync: %w", err)
	}
	st, err := state.Open(stateDir())
	if err != nil {
		return fmt.Errorf("rules sync: state: %w", err)
	}
	defer st.Close()
	prevGen, prevDigest, err := st.RuleCatalogState()
	if err != nil {
		return fmt.Errorf("rules sync: state: %w", err)
	}
	apply, err := rules.CheckBundleMonotonic(bundle.Generation, bundle.Digest, prevGen, prevDigest)
	if err != nil {
		return fmt.Errorf("rules sync: %w", err)
	}
	bundlePath := syncedRuleBundlePath()
	changed := apply
	if apply {
		if err := rules.WriteBundleFile(bundlePath, body); err != nil {
			return fmt.Errorf("rules sync: persist bundle: %w", err)
		}
		if err := st.SetRuleCatalogState(bundle.Generation, bundle.Digest, time.Now().UnixMilli()); err != nil {
			return fmt.Errorf("rules sync: persist state: %w", err)
		}
	} else if _, err := os.Stat(bundlePath); err != nil {
		// Same generation/digest state exists but file was removed: restore.
		if err := rules.WriteBundleFile(bundlePath, body); err != nil {
			return fmt.Errorf("rules sync: restore bundle: %w", err)
		}
		changed = true
	}
	enabled := 0
	for _, r := range bundle.Rules {
		if r.Enabled {
			enabled++
		}
	}
	out := syncResult{
		Synced: true, Changed: changed, Generation: bundle.Generation, Digest: bundle.Digest,
		Rules: len(bundle.Rules), Enabled: enabled, Path: bundlePath,
	}
	if !apply && !changed {
		out.Reason = "already current"
	}
	if *jsonOut {
		return emitJSON(out)
	}
	fmt.Printf("rules sync: %s generation=%d digest=%s rules=%d enabled=%d path=%s\n",
		map[bool]string{true: "applied", false: "unchanged"}[changed], out.Generation, shortDigest(out.Digest), out.Rules, out.Enabled, out.Path)
	return nil
}

func shortDigest(d string) string {
	if len(d) > 16 {
		return d[:16] + "…"
	}
	return d
}

func localObserveFindings(batch *contract.IngestBatch, dirs stringList, noBuiltin bool) ([]rules.LocalFinding, error) {
	cat, err := effectiveCatalog(dirs, noBuiltin, "", "")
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
