package verification

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DefaultMaxAgeDays is the evidence freshness limit used by the watch report.
const DefaultMaxAgeDays = 180

// ProbeFailure records a failed weekly probe run passed to the watch report.
type ProbeFailure struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	RunID      string `json:"runId,omitempty"`
	ObservedAt string `json:"observedAt,omitempty"`
}

// ProbeStatusFile is the optional JSON input for weekly probe outcomes.
type ProbeStatusFile struct {
	Probes []ProbeFailure `json:"probes"`
}

// WatchOptions controls staleness and drift reporting. Now is injectable for
// deterministic tests; zero means current UTC time.
type WatchOptions struct {
	Now             time.Time
	MaxAgeDays      int
	CurrentVersions map[string]map[string]string
	ProbeFailures   []ProbeFailure
}

// WatchFinding is one stale or drifted evidence item.
type WatchFinding struct {
	Surface         string `json:"surface,omitempty"`
	OS              string `json:"os,omitempty"`
	ObservedAt      string `json:"observedAt,omitempty"`
	AgeDays         int    `json:"ageDays,omitempty"`
	EvidenceVersion string `json:"evidenceVersion,omitempty"`
	CurrentVersion  string `json:"currentVersion,omitempty"`
	Message         string `json:"message"`
}

// WatchReport is the machine-readable staleness/drift report.
type WatchReport struct {
	GeneratedAt       string         `json:"generatedAt"`
	MaxAgeDays        int            `json:"maxAgeDays"`
	Entries           int            `json:"entries"`
	Stale             []WatchFinding `json:"stale"`
	AppVersionDrift   []WatchFinding `json:"appVersionDrift"`
	MissingAppVersion int            `json:"missingAppVersion"`
	ProbeFailures     []ProbeFailure `json:"probeFailures"`
	OK                bool           `json:"ok"`
}

// Watch reports stale evidence, app major-version drift, and probe failures.
func Watch(m Manifest, opts WatchOptions) (WatchReport, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	maxAgeDays := opts.MaxAgeDays
	if maxAgeDays == 0 {
		maxAgeDays = DefaultMaxAgeDays
	}
	if maxAgeDays < 0 {
		return WatchReport{}, fmt.Errorf("max age days must be positive")
	}
	maxAge := time.Duration(maxAgeDays) * 24 * time.Hour

	report := WatchReport{
		GeneratedAt:     now.Format(time.RFC3339),
		MaxAgeDays:      maxAgeDays,
		Entries:         len(m.Entries),
		Stale:           []WatchFinding{},
		AppVersionDrift: []WatchFinding{},
		ProbeFailures:   append([]ProbeFailure{}, opts.ProbeFailures...),
	}
	if opts.ProbeFailures == nil {
		report.ProbeFailures = []ProbeFailure{}
	}
	for _, p := range report.ProbeFailures {
		if strings.TrimSpace(p.Name) == "" {
			return WatchReport{}, fmt.Errorf("probe failure has empty name")
		}
	}

	byKey := make(map[string]Entry, len(m.Entries))
	for _, e := range m.Entries {
		byKey[e.Surface+"\x00"+e.OS] = e
		observedAt, err := time.Parse(time.RFC3339, e.ObservedAt)
		if err != nil {
			return WatchReport{}, fmt.Errorf("%s/%s: invalid observedAt: %w", e.Surface, e.OS, err)
		}
		age := now.Sub(observedAt)
		if age > maxAge {
			ageDays := int(age / (24 * time.Hour))
			report.Stale = append(report.Stale, WatchFinding{
				Surface:    e.Surface,
				OS:         e.OS,
				ObservedAt: e.ObservedAt,
				AgeDays:    ageDays,
				Message:    fmt.Sprintf("evidence is %d days old (limit %d days)", ageDays, maxAgeDays),
			})
		}
		if e.AppVersion == "" || e.AppVersion == "unrecorded" {
			report.MissingAppVersion++
		}
	}

	surfaces := make([]string, 0, len(opts.CurrentVersions))
	for surface := range opts.CurrentVersions {
		surfaces = append(surfaces, surface)
	}
	sort.Strings(surfaces)
	for _, surface := range surfaces {
		versions := opts.CurrentVersions[surface]
		oses := make([]string, 0, len(versions))
		for osName := range versions {
			oses = append(oses, osName)
		}
		sort.Strings(oses)
		for _, osName := range oses {
			current := strings.TrimSpace(versions[osName])
			e, ok := byKey[surface+"\x00"+osName]
			if !ok {
				return WatchReport{}, fmt.Errorf("current versions references unknown evidence %s/%s", surface, osName)
			}
			if current == "" {
				return WatchReport{}, fmt.Errorf("current version for %s/%s is empty", surface, osName)
			}
			if e.AppVersion == "unrecorded" || e.AppVersion == "" {
				continue
			}
			evMajor, evOK := MajorVersion(e.AppVersion)
			curMajor, curOK := MajorVersion(current)
			if !curOK {
				return WatchReport{}, fmt.Errorf("current version %q for %s/%s has no numeric major", current, surface, osName)
			}
			if !evOK {
				continue
			}
			if evMajor != curMajor {
				report.AppVersionDrift = append(report.AppVersionDrift, WatchFinding{
					Surface:         surface,
					OS:              osName,
					ObservedAt:      e.ObservedAt,
					EvidenceVersion: e.AppVersion,
					CurrentVersion:  current,
					Message:         fmt.Sprintf("app major version changed from %d to %d", evMajor, curMajor),
				})
			}
		}
	}

	report.OK = len(report.Stale) == 0 && len(report.AppVersionDrift) == 0 && len(report.ProbeFailures) == 0
	return report, nil
}

var majorVersionRe = regexp.MustCompile(`^[vV]?([0-9]+)(?:[._-]|$)`)

// MajorVersion extracts the leading numeric major version (e.g. v2.61.0 -> 2).
func MajorVersion(version string) (int, bool) {
	m := majorVersionRe.FindStringSubmatch(strings.TrimSpace(version))
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false
	}
	return n, true
}

// ParseCurrentVersions parses {"surface":"1.2.3"} or
// {"surface":{"darwin":"1.2.3","linux":"1.2.3"}}.
func ParseCurrentVersions(data []byte) (map[string]map[string]string, error) {
	var raw map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("parse current versions: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("parse current versions: trailing data")
	}
	out := make(map[string]map[string]string, len(raw))
	for surface, value := range raw {
		if strings.TrimSpace(surface) == "" {
			return nil, fmt.Errorf("parse current versions: empty surface")
		}
		var single string
		if err := json.Unmarshal(value, &single); err == nil {
			if strings.TrimSpace(single) == "" {
				return nil, fmt.Errorf("parse current versions: empty version for %s", surface)
			}
			perOS := make(map[string]string, len(SupportedOS))
			for _, osName := range SupportedOS {
				perOS[osName] = single
			}
			out[surface] = perOS
			continue
		}
		var perOS map[string]string
		if err := json.Unmarshal(value, &perOS); err != nil {
			return nil, fmt.Errorf("parse current versions for %s: expected string or OS map", surface)
		}
		if len(perOS) == 0 {
			return nil, fmt.Errorf("parse current versions for %s: empty OS map", surface)
		}
		for osName, version := range perOS {
			valid := false
			for _, allowed := range SupportedOS {
				if osName == allowed {
					valid = true
					break
				}
			}
			if !valid {
				return nil, fmt.Errorf("parse current versions for %s: unsupported OS %q", surface, osName)
			}
			if strings.TrimSpace(version) == "" {
				return nil, fmt.Errorf("parse current versions for %s/%s: empty version", surface, osName)
			}
		}
		out[surface] = perOS
	}
	return out, nil
}

// ParseProbeStatuses parses optional weekly probe outcomes and returns only
// non-successful probes for the watch report.
func ParseProbeStatuses(data []byte) ([]ProbeFailure, error) {
	var doc ProbeStatusFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse probe status: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("parse probe status: trailing data")
	}
	failed := make([]ProbeFailure, 0, len(doc.Probes))
	for i, p := range doc.Probes {
		if strings.TrimSpace(p.Name) == "" {
			return nil, fmt.Errorf("parse probe status: probes[%d] has empty name", i)
		}
		switch strings.ToLower(strings.TrimSpace(p.Status)) {
		case "success", "succeeded", "ok", "pass", "passed":
			continue
		case "failure", "failed", "error", "cancelled", "canceled", "timed_out", "timeout":
			failed = append(failed, p)
		default:
			return nil, fmt.Errorf("parse probe status: probes[%d] has invalid status %q", i, p.Status)
		}
	}
	return failed, nil
}
