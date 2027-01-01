// Command gen-coverage renders the canonical endpoint coverage registry and
// verification evidence manifest into the shared contract, generated
// documentation, server/dashboard types, and sensor status table.
// Run from sensor/: go run ./cmd/gen-coverage -write
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/aperture-security/aperture/sensor/capabilities"
	"github.com/aperture-security/aperture/sensor/hooksinstall"
	"github.com/aperture-security/aperture/sensor/verification"
)

const (
	generatedBlockBegin     = "<!-- BEGIN GENERATED VERIFICATION EVIDENCE -->"
	generatedBlockEnd       = "<!-- END GENERATED VERIFICATION EVIDENCE -->"
	generatedHookBlockBegin = "<!-- BEGIN GENERATED HOOK FAILURE MODES -->"
	generatedHookBlockEnd   = "<!-- END GENERATED HOOK FAILURE MODES -->"
)

type evidenceDoc struct {
	SchemaVersion int                  `json:"schemaVersion"`
	Summary       verification.Summary `json:"summary"`
	Entries       []verification.Entry `json:"entries"`
}

type contractDoc struct {
	SchemaVersion        int                    `json:"schemaVersion"`
	Summary              capabilities.Summary   `json:"summary"`
	Notes                []string               `json:"notes"`
	Surfaces             []capabilities.Surface `json:"surfaces"`
	VerificationEvidence evidenceDoc            `json:"verificationEvidence"`
}

func loadManifest(root string) (verification.Manifest, error) {
	m, err := verification.LoadFile(filepath.Join(root, "sensor", "capabilities", "verification_evidence.json"))
	if err != nil {
		return verification.Manifest{}, err
	}
	list := capabilities.All()
	known := make([]string, len(list))
	for i, s := range list {
		known[i] = s.Agent
	}
	if err := m.Validate(known, verification.SupportedOS); err != nil {
		return verification.Manifest{}, fmt.Errorf("verification evidence manifest invalid: %w", err)
	}
	return m, nil
}

func summarizeSurfaces(list []capabilities.Surface) capabilities.Summary {
	sum := capabilities.Summary{Surfaces: len(list)}
	for _, s := range list {
		if s.Forensic {
			sum.Forensic++
		}
		if s.LiveCapture {
			sum.Live++
		}
		if s.PreAction {
			sum.PreAction++
		}
		if s.Managed {
			sum.Managed++
		}
		if s.Verification == capabilities.Verified {
			sum.Verified++
		} else {
			sum.Unverified++
		}
		if len(s.Deferred) > 0 {
			sum.Deferred++
		}
		if len(s.Unsupported) > 0 {
			sum.Unsupported++
		}
	}
	return sum
}

func contract(manifest verification.Manifest) contractDoc {
	statuses := manifest.Statuses()
	list := capabilities.All()
	for i := range list {
		values, ok := statuses[list[i].Agent]
		if !ok {
			values = map[string]string{}
		}
		list[i] = capabilities.ApplyOSVerification(list[i], values)
	}
	return contractDoc{
		SchemaVersion: capabilities.SchemaVersion,
		Summary:       summarizeSurfaces(list),
		Notes:         capabilities.Notes(),
		Surfaces:      list,
		VerificationEvidence: evidenceDoc{
			SchemaVersion: manifest.SchemaVersion,
			Summary:       manifest.Summary(),
			Entries:       manifest.Entries,
		},
	}
}

func renderJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	if s == "" {
		return "—"
	}
	return s
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func kindCountsForOS(m verification.Manifest, osName string) map[string]int {
	out := map[string]int{}
	for _, e := range m.Entries {
		if e.OS == osName {
			out[e.EvidenceKind]++
		}
	}
	return out
}

func renderDocs(doc contractDoc) []byte {
	var b strings.Builder
	b.WriteString("# Endpoint coverage\n\n")
	b.WriteString("<!-- Generated from sensor/capabilities/registry.go and sensor/capabilities/verification_evidence.json by `go run ./cmd/gen-coverage -write`. Do not edit by hand. -->\n\n")
	b.WriteString("This matrix is the single source of truth for Aperture endpoint coverage. The sensor CLI,\n")
	b.WriteString("checkin telemetry, server/dashboard coverage matrix, and this document are generated from\n")
	b.WriteString("the same registry and verification evidence manifest. Unverified, deferred, unsupported,\n")
	b.WriteString("and trust-gated capabilities are labeled explicitly rather than inferred from product names.\n\n")
	b.WriteString(fmt.Sprintf("**Summary:** %d surfaces · %d parser-backed forensic · %d live-capable · %d pre-action (trust-gated) · %d managed · %d verified / %d unverified.\n\n",
		doc.Summary.Surfaces, doc.Summary.Forensic, doc.Summary.Live, doc.Summary.PreAction, doc.Summary.Managed, doc.Summary.Verified, doc.Summary.Unverified))

	b.WriteString("## OS verification evidence\n\n")
	b.WriteString("Per-OS statuses are derived from `sensor/capabilities/verification_evidence.json` and validated by\n")
	b.WriteString("the coverage generator. `verified` requires real-host session evidence (or an explicitly justified\n")
	b.WriteString("real-host bundle); fixture-only evidence stays `unverified`. Per-entry observed paths, sources,\n")
	b.WriteString("versions, and notes are in `contract/coverage.json`, `docs/UNIX-PATHS.md`, and `docs/WINDOWS-PATHS.md`.\n\n")
	b.WriteString("| OS | verified | partial | unverified | real-host-session | real-host-bundle | fixture-only | none |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|\n")
	for _, osName := range verification.SupportedOS {
		counts := doc.VerificationEvidence.Summary.Status[osName]
		kinds := kindCountsForOS(verification.Manifest{Entries: doc.VerificationEvidence.Entries}, osName)
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d | %d |\n",
			osName, counts.Verified, counts.Partial, counts.Unverified,
			kinds[verification.KindRealHostSession], kinds[verification.KindRealHostBundle],
			kinds[verification.KindFixtureOnly], kinds[verification.KindNone])
	}
	b.WriteString("\n")

	b.WriteString("## Surface matrix\n\n")
	b.WriteString("| Agent | Parser-backed (forensic) | Live capture | Pre-action / enforcement | Managed | OS verification (darwin / linux / windows) | Overall | Labels |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|\n")
	for _, s := range doc.Surfaces {
		osv := fmt.Sprintf("%s / %s / %s", s.OSVerification["darwin"], s.OSVerification["linux"], s.OSVerification["windows"])
		enforcement := s.Enforcement
		if s.PreAction {
			enforcement = "yes (" + s.Enforcement + ")"
		} else {
			enforcement = "no (" + s.Enforcement + ")"
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s | %s | %s |\n",
			s.Agent, yesNo(s.Forensic), yesNo(s.LiveCapture), enforcement, yesNo(s.Managed), osv, s.Verification, strings.Join(s.Labels, ", "))
	}

	b.WriteString("\n## Status vocabulary\n\n")
	for _, note := range doc.Notes {
		b.WriteString("- " + note + "\n")
	}

	b.WriteString("\n## Trust gates for pre-action enforcement\n\n")
	seenGates := map[string]bool{}
	for _, s := range doc.Surfaces {
		for _, gate := range s.TrustGates {
			if !seenGates[gate] {
				seenGates[gate] = true
				b.WriteString("- " + gate + "\n")
			}
		}
	}

	b.WriteString("\n## Per-surface limits and notes\n\n")
	for _, s := range doc.Surfaces {
		var parts []string
		if len(s.Deferred) > 0 {
			parts = append(parts, "deferred: "+strings.Join(s.Deferred, ", "))
		}
		if len(s.Unsupported) > 0 {
			parts = append(parts, "unsupported: "+strings.Join(s.Unsupported, ", "))
		}
		parts = append(parts, s.Notes...)
		if len(parts) == 0 {
			parts = append(parts, "No additional limits declared.")
		}
		b.WriteString(fmt.Sprintf("- **`%s`** — %s\n", s.Agent, strings.Join(parts, "; ")))
	}

	b.WriteString("\n## CLI and telemetry\n\n")
	b.WriteString("- `aperture-sensor capabilities` / `capabilities --json` print this registry.\n")
	b.WriteString("- `aperture-sensor agents` adds local install/hook state to the same rows.\n")
	b.WriteString("- `aperture-sensor doctor` reports local source presence, the coverage summary, path bundles, installed-hook count, synced rule catalog, and remote/collector health; checkin telemetry reports per-integration sessions, last observed event time, parser diagnostics, and hook install state.\n")
	b.WriteString("- `GET /api/v1/coverage/matrix` and the dashboard Coverage page merge this generated registry with per-machine checkin telemetry.\n")
	b.WriteString("- `cd sensor && go run ./cmd/verification-watch` reports stale evidence (180-day default), app major-version drift (`-app-versions`), and failed weekly probes (`-probe-status`/`-probe-failure`); `-json` emits a machine-readable report.\n")
	return []byte(b.String())
}

func renderEvidenceTable(b *strings.Builder, m verification.Manifest, surfaces []capabilities.Surface, osName, title string) {
	counts := m.Summary().Status[osName]
	kinds := kindCountsForOS(m, osName)
	fmt.Fprintf(b, "### %s verification evidence\n\n", title)
	fmt.Fprintf(b, "**Summary:** %d verified · %d partial · %d unverified · evidence kinds: real-host-session %d, real-host-bundle %d, fixture-only %d, none %d.\n\n",
		counts.Verified, counts.Partial, counts.Unverified,
		kinds[verification.KindRealHostSession], kinds[verification.KindRealHostBundle],
		kinds[verification.KindFixtureOnly], kinds[verification.KindNone])
	b.WriteString("| Surface | Status | Evidence kind | App version | Observed at | Source | Artifact | Observed paths | Notes |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|\n")
	for _, s := range surfaces {
		e, _ := m.EntryFor(s.Agent, osName)
		fmt.Fprintf(b, "| `%s` | %s | %s | %s | %s | %s | %s | %s | %s |\n",
			s.Agent,
			mdCell(e.Status),
			mdCell(e.EvidenceKind),
			mdCell(e.AppVersion),
			mdCell(e.ObservedAt),
			mdCell(e.Source),
			mdCell(e.ArtifactRef),
			mdCell(strings.Join(e.ObservedPaths, "; ")),
			mdCell(e.Notes))
	}
	b.WriteString("\n")
}

func renderUnixEvidenceSection(m verification.Manifest, surfaces []capabilities.Surface) []byte {
	var b strings.Builder
	b.WriteString("<!-- Generated from sensor/capabilities/verification_evidence.json by `go run ./cmd/gen-coverage -write`. Do not edit by hand. -->\n\n")
	summary := m.Summary()
	fmt.Fprintf(&b, "**Generated summary:** darwin — %d verified / %d partial / %d unverified · linux — %d verified / %d partial / %d unverified.\n\n",
		summary.Status["darwin"].Verified, summary.Status["darwin"].Partial, summary.Status["darwin"].Unverified,
		summary.Status["linux"].Verified, summary.Status["linux"].Partial, summary.Status["linux"].Unverified)
	renderEvidenceTable(&b, m, surfaces, "darwin", "macOS (`darwin`)")
	renderEvidenceTable(&b, m, surfaces, "linux", "Linux (`linux`)")
	return []byte(strings.TrimRight(b.String(), "\n"))
}

func renderWindowsEvidenceSection(m verification.Manifest, surfaces []capabilities.Surface) []byte {
	var b strings.Builder
	b.WriteString("<!-- Generated from sensor/capabilities/verification_evidence.json by `go run ./cmd/gen-coverage -write`. Do not edit by hand. -->\n\n")
	summary := m.Summary()
	fmt.Fprintf(&b, "**Generated summary:** windows — %d verified / %d partial / %d unverified.\n\n",
		summary.Status["windows"].Verified, summary.Status["windows"].Partial, summary.Status["windows"].Unverified)
	renderEvidenceTable(&b, m, surfaces, "windows", "Windows (`windows`)")
	return []byte(strings.TrimRight(b.String(), "\n"))
}

func injectGeneratedSection(existing, beginMarker, endMarker string, generated []byte) ([]byte, error) {
	start := strings.Index(existing, beginMarker)
	if start < 0 {
		return nil, fmt.Errorf("missing %s marker", beginMarker)
	}
	contentStart := start + len(beginMarker)
	relEnd := strings.Index(existing[contentStart:], endMarker)
	if relEnd < 0 {
		return nil, fmt.Errorf("missing %s marker", endMarker)
	}
	end := contentStart + relEnd
	var b strings.Builder
	b.WriteString(existing[:contentStart])
	b.WriteByte('\n')
	b.WriteString(strings.Trim(string(generated), "\n"))
	b.WriteByte('\n')
	b.WriteString(existing[end:])
	return []byte(b.String()), nil
}

func renderHookFailureModes() []byte {
	adapters := hooksinstall.AllAdapters()
	var b strings.Builder
	b.WriteString("<!-- Generated from sensor/hooksinstall/failure_modes.go and adapter metadata by `go run ./cmd/gen-coverage -write`. Do not edit by hand. -->\n\n")
	b.WriteString("## Hook failure-mode metadata\n\n")
	b.WriteString("Host failure mode describes timeout/crash/loader behavior; script-level deny behavior is documented in each adapter's notes. ")
	b.WriteString("Prompt hooks intentionally fail open on endpoint outage where a synchronous prompt-submission hook exists. ")
	b.WriteString("An installed adapter emits advisories for fail-open/unknown host modes, missing prompt gates, and unverified/unsupported Windows execution.\n\n")
	b.WriteString("| Adapter | Name | Host hook failure mode | Prompt hook failure mode | Windows hook execution |\n")
	b.WriteString("|---|---|---|---|---|\n")
	for _, adapter := range adapters {
		info := adapter.Info()
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s |\n",
			info.ID, mdCell(info.Name), mdCell(info.HostHookFailureMode), mdCell(info.PromptHookFailureMode), mdCell(info.WindowsHookExecution))
	}
	return []byte(strings.TrimRight(b.String(), "\n"))
}

const tsPreamble = `/**
 * Generated from sensor/capabilities/registry.go and sensor/capabilities/verification_evidence.json
 * by ` + "`go run ./cmd/gen-coverage -write`" + `. Do not edit by hand. Run the generator after
 * changing the coverage registry or verification evidence manifest.
 */
export type CoverageVerificationStatus = 'verified' | 'partial' | 'unverified';
export type CoverageEvidenceKind = 'real-host-session' | 'real-host-bundle' | 'fixture-only' | 'none';
export type CoverageEvidenceSource = 'unix-probe' | 'windows-probe' | 'manual-lab' | 'ci-fixture';

export interface CoverageSurface {
  agent: string;
  forensic: boolean;
  liveCapture: boolean;
  preAction: boolean;
  managed: boolean;
  enforcement: 'trust-gated' | 'none';
  os: string[];
  osVerification: Record<string, CoverageVerificationStatus>;
  verification: 'verified' | 'unverified';
  labels: string[];
  hookAdapter?: string;
  adapters?: string[];
  pathBundles?: string[];
  deferred?: string[];
  unsupported?: string[];
  trustGates?: string[];
  notes?: string[];
}

export interface CoverageSummary {
  surfaces: number;
  forensic: number;
  live: number;
  preAction: number;
  managed: number;
  verified: number;
  unverified: number;
  deferred: number;
  unsupported: number;
}

export interface CoverageStatusCounts {
  verified: number;
  partial: number;
  unverified: number;
}

export interface CoverageVerificationSummary {
  entries: number;
  status: Record<string, CoverageStatusCounts>;
  evidenceKind: Record<string, number>;
  sources: Record<string, number>;
}

export interface CoverageVerificationEvidenceEntry {
  surface: string;
  os: string;
  status: CoverageVerificationStatus;
  evidenceKind: CoverageEvidenceKind;
  appVersion: string;
  observedAt: string;
  source: CoverageEvidenceSource;
  artifactRef: string;
  runId: string;
  observedPaths: string[];
  notes: string;
  bundleJustification?: string;
}

export interface CoverageVerificationEvidence {
  schemaVersion: number;
  summary: CoverageVerificationSummary;
  entries: CoverageVerificationEvidenceEntry[];
}

`

func renderTS(c contractDoc) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(tsPreamble)
	fmt.Fprintf(&b, "export const COVERAGE_SCHEMA_VERSION = %d;\n\n", c.SchemaVersion)
	notes, err := json.MarshalIndent(c.Notes, "", "  ")
	if err != nil {
		return nil, err
	}
	b.WriteString("export const COVERAGE_NOTES: string[] = ")
	b.Write(notes)
	b.WriteString(";\n\n")
	sum, err := json.MarshalIndent(c.Summary, "", "  ")
	if err != nil {
		return nil, err
	}
	b.WriteString("export const COVERAGE_SUMMARY: CoverageSummary = ")
	b.Write(sum)
	b.WriteString(";\n\n")
	surfaces, err := json.MarshalIndent(c.Surfaces, "", "  ")
	if err != nil {
		return nil, err
	}
	b.WriteString("export const COVERAGE_REGISTRY: CoverageSurface[] = ")
	b.Write(surfaces)
	b.WriteString(" as CoverageSurface[];\n\n")
	evidence, err := json.MarshalIndent(c.VerificationEvidence, "", "  ")
	if err != nil {
		return nil, err
	}
	b.WriteString("export const COVERAGE_VERIFICATION_EVIDENCE: CoverageVerificationEvidence = ")
	b.Write(evidence)
	b.WriteString(";\n")
	return b.Bytes(), nil
}

func statusCode(status string) (uint8, error) {
	switch status {
	case capabilities.Unverified:
		return 0, nil
	case capabilities.Partial:
		return 1, nil
	case capabilities.Verified:
		return 2, nil
	default:
		return 0, fmt.Errorf("invalid verification status %q", status)
	}
}

func renderGo(manifest verification.Manifest, surfaces []capabilities.Surface) ([]byte, error) {
	statuses := manifest.Statuses()
	var b strings.Builder
	b.WriteString("// Code generated by `go run ./cmd/gen-coverage -write` from verification_evidence.json. DO NOT EDIT.\n\n")
	b.WriteString("package capabilities\n\n")
	b.WriteString("// generatedOSVerification maps each surface to its per-OS status code in\n")
	b.WriteString("// darwin, linux, windows order (0=unverified, 1=partial, 2=verified).\n")
	b.WriteString("var generatedOSVerification = map[string][3]uint8{\n")
	for _, s := range surfaces {
		values := statuses[s.Agent]
		codes := make([]string, 3)
		for i, osName := range verification.SupportedOS {
			code, err := statusCode(values[osName])
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", s.Agent, osName, err)
			}
			codes[i] = strconv.Itoa(int(code))
		}
		fmt.Fprintf(&b, "\t%q: {%s, %s, %s},\n", s.Agent, codes[0], codes[1], codes[2])
	}
	b.WriteString("}\n")
	src, err := format.Source([]byte(b.String()))
	if err != nil {
		return nil, fmt.Errorf("format generated Go: %w", err)
	}
	return src, nil
}

// renderAll returns the generated artifacts keyed by repo-relative path.
func renderAll(root string) (map[string][]byte, error) {
	manifest, err := loadManifest(root)
	if err != nil {
		return nil, err
	}
	doc := contract(manifest)
	contractBytes, err := renderJSON(doc)
	if err != nil {
		return nil, err
	}
	tsBytes, err := renderTS(doc)
	if err != nil {
		return nil, err
	}
	goBytes, err := renderGo(manifest, doc.Surfaces)
	if err != nil {
		return nil, err
	}

	unixExisting, err := os.ReadFile(filepath.Join(root, "docs/UNIX-PATHS.md"))
	if err != nil {
		return nil, err
	}
	unixBytes, err := injectGeneratedSection(string(unixExisting), generatedBlockBegin, generatedBlockEnd, renderUnixEvidenceSection(manifest, doc.Surfaces))
	if err != nil {
		return nil, fmt.Errorf("docs/UNIX-PATHS.md: %w", err)
	}
	windowsExisting, err := os.ReadFile(filepath.Join(root, "docs/WINDOWS-PATHS.md"))
	if err != nil {
		return nil, err
	}
	windowsBytes, err := injectGeneratedSection(string(windowsExisting), generatedBlockBegin, generatedBlockEnd, renderWindowsEvidenceSection(manifest, doc.Surfaces))
	if err != nil {
		return nil, fmt.Errorf("docs/WINDOWS-PATHS.md: %w", err)
	}
	hooksExisting, err := os.ReadFile(filepath.Join(root, "docs/HOOKS.md"))
	if err != nil {
		return nil, err
	}
	hooksBytes, err := injectGeneratedSection(string(hooksExisting), generatedHookBlockBegin, generatedHookBlockEnd, renderHookFailureModes())
	if err != nil {
		return nil, fmt.Errorf("docs/HOOKS.md: %w", err)
	}

	return map[string][]byte{
		"contract/coverage.json":                        contractBytes,
		"docs/COVERAGE.md":                              renderDocs(doc),
		"docs/HOOKS.md":                                 hooksBytes,
		"docs/UNIX-PATHS.md":                            unixBytes,
		"docs/WINDOWS-PATHS.md":                         windowsBytes,
		"server/src/coverage-registry.generated.ts":     tsBytes,
		"sensor/capabilities/verification_generated.go": goBytes,
	}, nil
}

func repoRoot() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	// Tests and `go run` from sensor/ run with working dir = package dir
	// (sensor/cmd/gen-coverage), while a manual run may be from repo root.
	markers := []string{
		filepath.Join(wd, "..", "..", ".."),
		filepath.Join(wd, "..", ".."),
		filepath.Join(wd, ".."),
		wd,
	}
	for _, candidate := range markers {
		abs, err := filepath.Abs(candidate)
		if err != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(abs, "sensor", "capabilities", "registry.go")); err == nil {
			return abs, nil
		}
	}
	return "", fmt.Errorf("could not locate repository root from %s", wd)
}

func writeAll(root string, files map[string][]byte) error {
	paths := make([]string, 0, len(files))
	for rel := range files {
		paths = append(paths, rel)
	}
	sort.Strings(paths)
	for _, rel := range paths {
		dst := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dst, files[rel], 0o644); err != nil {
			return err
		}
		fmt.Println("wrote", rel)
	}
	return nil
}

func main() {
	write := flag.Bool("write", false, "write generated artifacts")
	flag.Parse()
	root, err := repoRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	files, err := renderAll(root)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *write {
		if err := writeAll(root, files); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	rels := make([]string, 0, len(files))
	for rel := range files {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	for _, rel := range rels {
		want := files[rel]
		got, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			fmt.Fprintln(os.Stderr, "missing generated file:", rel, err)
			os.Exit(1)
		}
		if !bytes.Equal(got, want) {
			fmt.Fprintf(os.Stderr, "generated file is stale: %s (run `go run ./cmd/gen-coverage -write` from sensor/)\n", rel)
			os.Exit(1)
		}
	}
	fmt.Println("coverage generated artifacts are current")
}
