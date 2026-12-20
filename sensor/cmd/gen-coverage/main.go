// Command gen-coverage renders the canonical endpoint coverage registry into
// the shared contract, generated documentation, and server/dashboard types.
// Run from sensor/: go run ./cmd/gen-coverage -write
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aperture-security/aperture/sensor/capabilities"
)

type contractDoc struct {
	SchemaVersion int                    `json:"schemaVersion"`
	Summary       capabilities.Summary   `json:"summary"`
	Notes         []string               `json:"notes"`
	Surfaces      []capabilities.Surface `json:"surfaces"`
}

func contract() contractDoc {
	return contractDoc{
		SchemaVersion: capabilities.SchemaVersion,
		Summary:       capabilities.Summarize(),
		Notes:         capabilities.Notes(),
		Surfaces:      capabilities.All(),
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

func renderDocs(c contractDoc) []byte {
	var b strings.Builder
	b.WriteString("# Endpoint coverage\n\n")
	b.WriteString("<!-- Generated from sensor/capabilities/registry.go by `go run ./cmd/gen-coverage -write`. Do not edit by hand. -->\n\n")
	b.WriteString("This matrix is the single source of truth for Aperture endpoint coverage. The sensor CLI,\n")
	b.WriteString("checkin telemetry, server/dashboard coverage matrix, and this document are generated from\n")
	b.WriteString("the same registry. Unverified, deferred, unsupported, and trust-gated capabilities are\n")
	b.WriteString("labeled explicitly rather than inferred from product names.\n\n")
	b.WriteString(fmt.Sprintf("**Summary:** %d surfaces · %d parser-backed forensic · %d live-capable · %d pre-action (trust-gated) · %d managed · %d verified / %d unverified.\n\n",
		c.Summary.Surfaces, c.Summary.Forensic, c.Summary.Live, c.Summary.PreAction, c.Summary.Managed, c.Summary.Verified, c.Summary.Unverified))

	b.WriteString("## Surface matrix\n\n")
	b.WriteString("| Agent | Parser-backed (forensic) | Live capture | Pre-action / enforcement | Managed | OS verification (darwin / linux / windows) | Overall | Labels |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|\n")
	for _, s := range c.Surfaces {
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
	for _, note := range c.Notes {
		b.WriteString("- " + note + "\n")
	}

	b.WriteString("\n## Trust gates for pre-action enforcement\n\n")
	seenGates := map[string]bool{}
	for _, s := range c.Surfaces {
		for _, gate := range s.TrustGates {
			if !seenGates[gate] {
				seenGates[gate] = true
				b.WriteString("- " + gate + "\n")
			}
		}
	}

	b.WriteString("\n## Per-surface limits and notes\n\n")
	for _, s := range c.Surfaces {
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
	return []byte(b.String())
}

const tsPreamble = `/**
 * Generated from sensor/capabilities/registry.go by ` + "`go run ./cmd/gen-coverage -write`" + `.
 * Do not edit by hand. Run the generator after changing the coverage registry.
 */
export interface CoverageSurface {
  agent: string;
  forensic: boolean;
  liveCapture: boolean;
  preAction: boolean;
  managed: boolean;
  enforcement: 'trust-gated' | 'none';
  os: string[];
  osVerification: Record<string, 'verified' | 'partial' | 'unverified'>;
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
	b.WriteString(" as CoverageSurface[];\n")
	return b.Bytes(), nil
}

// renderAll returns the generated artifacts keyed by repo-relative path.
func renderAll() (map[string][]byte, error) {
	doc := contract()
	contractBytes, err := renderJSON(doc)
	if err != nil {
		return nil, err
	}
	tsBytes, err := renderTS(doc)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{
		"contract/coverage.json":                    contractBytes,
		"docs/COVERAGE.md":                          renderDocs(doc),
		"server/src/coverage-registry.generated.ts": tsBytes,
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
	for rel, data := range files {
		dst := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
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
	files, err := renderAll()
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
	for rel, want := range files {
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
