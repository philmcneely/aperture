// Command verification-watch reports stale verification evidence, app major
// version drift, and failed weekly probes. It exits non-zero when any finding
// is present so a scheduled job can surface it.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/capabilities"
	"github.com/aperture-security/aperture/sensor/verification"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	v = strings.TrimSpace(v)
	if v == "" {
		return fmt.Errorf("empty value")
	}
	*s = append(*s, v)
	return nil
}

func repoRoot() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for _, candidate := range []string{
		filepath.Join(wd, "..", "..", ".."),
		filepath.Join(wd, "..", ".."),
		filepath.Join(wd, ".."),
		wd,
	} {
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

func parseNow(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", value); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("invalid -now value %q (use RFC3339 or YYYY-MM-DD)", value)
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verification-watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	manifestPath := fs.String("manifest", "", "path to verification_evidence.json (default: repository manifest)")
	nowValue := fs.String("now", "", "report time (RFC3339 or YYYY-MM-DD; default now)")
	maxAgeDays := fs.Int("max-age-days", verification.DefaultMaxAgeDays, "stale evidence age limit in days")
	appVersionsPath := fs.String("app-versions", "", "optional JSON map of current app versions to detect major-version drift")
	probeStatusPath := fs.String("probe-status", "", "optional JSON file of weekly probe outcomes")
	jsonOut := fs.Bool("json", false, "emit the report as JSON")
	var probeFailures stringList
	fs.Var(&probeFailures, "probe-failure", "name of a failed probe job (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *manifestPath == "" {
		root, err := repoRoot()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		*manifestPath = filepath.Join(root, "sensor", "capabilities", "verification_evidence.json")
	}
	now, err := parseNow(*nowValue)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	manifest, err := verification.LoadFile(*manifestPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	surfaces := capabilities.All()
	known := make([]string, len(surfaces))
	for i, s := range surfaces {
		known[i] = s.Agent
	}
	if err := manifest.Validate(known, verification.SupportedOS); err != nil {
		fmt.Fprintln(stderr, "verification evidence manifest invalid:", err)
		return 1
	}

	var currentVersions map[string]map[string]string
	if *appVersionsPath != "" {
		data, err := os.ReadFile(*appVersionsPath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		currentVersions, err = verification.ParseCurrentVersions(data)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}

	failures := make([]verification.ProbeFailure, 0, len(probeFailures))
	if *probeStatusPath != "" {
		data, err := os.ReadFile(*probeStatusPath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		parsed, err := verification.ParseProbeStatuses(data)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		failures = append(failures, parsed...)
	}
	for _, name := range probeFailures {
		failures = append(failures, verification.ProbeFailure{Name: name, Status: "failure"})
	}

	report, err := verification.Watch(manifest, verification.WatchOptions{
		Now:             now,
		MaxAgeDays:      *maxAgeDays,
		CurrentVersions: currentVersions,
		ProbeFailures:   failures,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	} else {
		fmt.Fprintf(stdout, "verification evidence watch: %d entries, limit=%d days, generated=%s\n",
			report.Entries, report.MaxAgeDays, report.GeneratedAt)
		fmt.Fprintf(stdout, "stale=%d app-major-drift=%d probe-failures=%d missing-app-version=%d\n",
			len(report.Stale), len(report.AppVersionDrift), len(report.ProbeFailures), report.MissingAppVersion)
		for _, f := range report.Stale {
			fmt.Fprintf(stdout, "STALE %s/%s: %s\n", f.Surface, f.OS, f.Message)
		}
		for _, f := range report.AppVersionDrift {
			fmt.Fprintf(stdout, "DRIFT %s/%s: evidence=%s current=%s: %s\n",
				f.Surface, f.OS, f.EvidenceVersion, f.CurrentVersion, f.Message)
		}
		for _, p := range report.ProbeFailures {
			fmt.Fprintf(stdout, "PROBE %s: status=%s", p.Name, p.Status)
			if p.RunID != "" {
				fmt.Fprintf(stdout, " run=%s", p.RunID)
			}
			fmt.Fprintln(stdout)
		}
		if report.OK {
			fmt.Fprintln(stdout, "status: OK")
		} else {
			fmt.Fprintln(stdout, "status: ATTENTION")
		}
	}
	if !report.OK {
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
