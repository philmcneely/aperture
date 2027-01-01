// Package verification validates and reports on endpoint verification
// evidence. The manifest is bounded and non-secret: it records where and when
// an OS-level status was observed, never raw user paths, emails, or secrets.
package verification

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

// ManifestSchemaVersion versions the verification evidence manifest.
const ManifestSchemaVersion = 1

// Status values mirrored from the coverage registry.
const (
	StatusVerified   = "verified"
	StatusPartial    = "partial"
	StatusUnverified = "unverified"
)

// Evidence kinds describe what was actually observed on a host.
const (
	KindRealHostSession = "real-host-session"
	KindRealHostBundle  = "real-host-bundle"
	KindFixtureOnly     = "fixture-only"
	KindNone            = "none"
)

// Evidence sources identify how an observation was collected.
const (
	SourceUnixProbe    = "unix-probe"
	SourceWindowsProbe = "windows-probe"
	SourceManualLab    = "manual-lab"
	SourceCIFixture    = "ci-fixture"
)

// SupportedOS lists the OS keys required by the coverage registry.
var SupportedOS = []string{"darwin", "linux", "windows"}

const (
	maxManifestBytes    = 1 << 20
	maxEntries          = 512
	maxSurfaceLen       = 64
	maxObservedPaths    = 16
	maxObservedPathLen  = 256
	maxAppVersionLen    = 64
	maxArtifactRefLen   = 200
	maxRunIDLen         = 128
	maxNotesLen         = 600
	maxJustificationLen = 300
)

// Manifest is the bounded per-(surface, OS) verification evidence ledger.
type Manifest struct {
	SchemaVersion int     `json:"schemaVersion"`
	Entries       []Entry `json:"entries"`
}

// Entry records one verification observation for a surface on an OS.
type Entry struct {
	Surface             string   `json:"surface"`
	OS                  string   `json:"os"`
	Status              string   `json:"status"`
	EvidenceKind        string   `json:"evidenceKind"`
	AppVersion          string   `json:"appVersion"`
	ObservedAt          string   `json:"observedAt"`
	Source              string   `json:"source"`
	ArtifactRef         string   `json:"artifactRef"`
	RunID               string   `json:"runId"`
	ObservedPaths       []string `json:"observedPaths"`
	Notes               string   `json:"notes"`
	BundleJustification string   `json:"bundleJustification,omitempty"`
}

// StatusCounts is the status summary for one OS.
type StatusCounts struct {
	Verified   int `json:"verified"`
	Partial    int `json:"partial"`
	Unverified int `json:"unverified"`
}

// Summary is the machine-derived aggregate evidence summary.
type Summary struct {
	Entries      int                     `json:"entries"`
	Status       map[string]StatusCounts `json:"status"`
	EvidenceKind map[string]int          `json:"evidenceKind"`
	Sources      map[string]int          `json:"sources"`
}

var (
	validStatuses = map[string]bool{
		StatusVerified: true, StatusPartial: true, StatusUnverified: true,
	}
	validKinds = map[string]bool{
		KindRealHostSession: true, KindRealHostBundle: true, KindFixtureOnly: true, KindNone: true,
	}
	validSources = map[string]bool{
		SourceUnixProbe: true, SourceWindowsProbe: true, SourceManualLab: true, SourceCIFixture: true,
	}

	appVersionRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+()/-]{0,63}$`)
	pathTemplateRe = regexp.MustCompile(`^[A-Za-z0-9~%$./_{}<>:*,+|\\ -]+$`)
	driveAbsRe     = regexp.MustCompile(`^[A-Za-z]:[\\/]`)

	emailRe              = regexp.MustCompile(`(?i)[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}`)
	privateUnixPathRe    = regexp.MustCompile(`(?i)(^|[^a-z0-9])/(users|home|private/(var|tmp|etc))/`)
	privateWindowsPathRe = regexp.MustCompile(`(?i)[a-z]:\\users\\`)
	fileURLRe            = regexp.MustCompile(`(?i)\bfile://`)
	pemRe                = regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	tokenPrefixRe        = regexp.MustCompile(`(?i)\b(?:ghp|gho|ghu|ghs|ghr)_[a-z0-9]{20,}\b|\bgithub_pat_[a-z0-9_]{20,}\b|\bAKIA[0-9A-Z]{16}\b|\bsk-[a-z0-9_-]{20,}\b|\bxox[abprs]-[a-z0-9-]{10,}\b|\bAIza[0-9A-Za-z_-]{20,}\b`)
	bearerRe             = regexp.MustCompile(`(?i)\bBearer\s+[a-z0-9._~+/-]{16,}`)
	secretAssignRe       = regexp.MustCompile(`(?i)\b(?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*["']?[a-z0-9._~+/-]{12,}`)
	jwtRe                = regexp.MustCompile(`(?i)\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
)

// LoadFile reads and parses the manifest with a hard byte cap.
func LoadFile(path string) (Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return Manifest{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil {
		return Manifest{}, err
	}
	if len(data) > maxManifestBytes {
		return Manifest{}, fmt.Errorf("verification evidence manifest exceeds %d bytes", maxManifestBytes)
	}
	return Parse(data)
}

// Parse decodes a manifest strictly (no unknown fields or trailing data).
func Parse(data []byte) (Manifest, error) {
	if len(data) > maxManifestBytes {
		return Manifest{}, fmt.Errorf("verification evidence manifest exceeds %d bytes", maxManifestBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("parse verification evidence: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Manifest{}, fmt.Errorf("parse verification evidence: trailing data")
	}
	return m, nil
}

// Validate checks schema, coverage completeness, status/evidence consistency,
// bounds, and privacy hygiene for every entry.
func (m Manifest) Validate(knownSurfaces []string, oses []string) error {
	if m.SchemaVersion != ManifestSchemaVersion {
		return fmt.Errorf("unsupported verification evidence schemaVersion %d", m.SchemaVersion)
	}
	if len(m.Entries) > maxEntries {
		return fmt.Errorf("verification evidence has %d entries (max %d)", len(m.Entries), maxEntries)
	}
	if len(oses) == 0 {
		oses = SupportedOS
	}
	known := make(map[string]bool, len(knownSurfaces))
	for _, surface := range knownSurfaces {
		if surface == "" {
			return fmt.Errorf("known surface list contains an empty name")
		}
		if known[surface] {
			return fmt.Errorf("known surface list contains duplicate %q", surface)
		}
		known[surface] = true
	}
	allowedOS := make(map[string]bool, len(oses))
	for _, osName := range oses {
		allowedOS[osName] = true
	}

	seen := make(map[string]bool, len(knownSurfaces)*len(oses))
	for i, e := range m.Entries {
		where := fmt.Sprintf("entries[%d]", i)
		if !known[e.Surface] {
			return fmt.Errorf("%s: unknown surface %q", where, e.Surface)
		}
		if !allowedOS[e.OS] {
			return fmt.Errorf("%s: unsupported OS %q", where, e.OS)
		}
		key := e.Surface + "\x00" + e.OS
		if seen[key] {
			return fmt.Errorf("%s: duplicate evidence for %s/%s", where, e.Surface, e.OS)
		}
		seen[key] = true
		if err := validateEntry(e); err != nil {
			return fmt.Errorf("%s (%s/%s): %w", where, e.Surface, e.OS, err)
		}
	}
	for _, surface := range knownSurfaces {
		for _, osName := range oses {
			if !seen[surface+"\x00"+osName] {
				return fmt.Errorf("missing verification evidence for %s/%s", surface, osName)
			}
		}
	}
	if len(m.Entries) != len(knownSurfaces)*len(oses) {
		return fmt.Errorf("verification evidence has %d entries, expected %d", len(m.Entries), len(knownSurfaces)*len(oses))
	}
	return nil
}

func validateEntry(e Entry) error {
	if e.Surface == "" || len(e.Surface) > maxSurfaceLen {
		return fmt.Errorf("surface must be 1..%d chars", maxSurfaceLen)
	}
	if !validStatuses[e.Status] {
		return fmt.Errorf("invalid status %q", e.Status)
	}
	if !validKinds[e.EvidenceKind] {
		return fmt.Errorf("invalid evidenceKind %q", e.EvidenceKind)
	}
	if !validSources[e.Source] {
		return fmt.Errorf("invalid source %q", e.Source)
	}
	if e.AppVersion == "" || len(e.AppVersion) > maxAppVersionLen || !appVersionRe.MatchString(e.AppVersion) {
		return fmt.Errorf("appVersion must be 1..%d chars matching version/placeholder syntax", maxAppVersionLen)
	}
	if _, err := time.Parse(time.RFC3339, e.ObservedAt); err != nil {
		return fmt.Errorf("observedAt must be RFC3339: %w", err)
	}
	if e.ArtifactRef == "" || len(e.ArtifactRef) > maxArtifactRefLen {
		return fmt.Errorf("artifactRef must be 1..%d chars", maxArtifactRefLen)
	}
	if e.RunID == "" || len(e.RunID) > maxRunIDLen {
		return fmt.Errorf("runId must be 1..%d chars", maxRunIDLen)
	}
	if len(e.Notes) > maxNotesLen {
		return fmt.Errorf("notes exceeds %d chars", maxNotesLen)
	}
	if len(e.BundleJustification) > maxJustificationLen {
		return fmt.Errorf("bundleJustification exceeds %d chars", maxJustificationLen)
	}
	if e.ObservedPaths == nil {
		return fmt.Errorf("observedPaths must be present (use [] when none were observed)")
	}
	if len(e.ObservedPaths) > maxObservedPaths {
		return fmt.Errorf("observedPaths has %d entries (max %d)", len(e.ObservedPaths), maxObservedPaths)
	}

	switch e.Status {
	case StatusVerified:
		if e.EvidenceKind != KindRealHostSession && e.EvidenceKind != KindRealHostBundle {
			return fmt.Errorf("verified requires real-host-session or justified real-host-bundle evidence, got %q", e.EvidenceKind)
		}
		if e.EvidenceKind == KindRealHostBundle && strings.TrimSpace(e.BundleJustification) == "" {
			return fmt.Errorf("verified with real-host-bundle requires a bundleJustification")
		}
		if len(e.ObservedPaths) == 0 {
			return fmt.Errorf("verified requires at least one observed path template")
		}
	case StatusPartial:
		if e.EvidenceKind != KindRealHostSession && e.EvidenceKind != KindRealHostBundle {
			return fmt.Errorf("partial requires real-host-session or real-host-bundle evidence, got %q", e.EvidenceKind)
		}
		if len(e.ObservedPaths) == 0 {
			return fmt.Errorf("partial requires at least one observed path template")
		}
	case StatusUnverified:
		if e.EvidenceKind != KindNone && e.EvidenceKind != KindFixtureOnly {
			return fmt.Errorf("unverified evidenceKind must be none or fixture-only, got %q", e.EvidenceKind)
		}
	}
	if e.EvidenceKind == KindNone {
		if e.Status != StatusUnverified {
			return fmt.Errorf("none evidence requires unverified status")
		}
		if len(e.ObservedPaths) != 0 {
			return fmt.Errorf("none evidence must not claim observedPaths")
		}
	}
	if e.EvidenceKind == KindFixtureOnly {
		if e.Source != SourceCIFixture {
			return fmt.Errorf("fixture-only evidence requires ci-fixture source, got %q", e.Source)
		}
		if e.Status != StatusUnverified {
			return fmt.Errorf("fixture-only evidence must remain unverified, got %q", e.Status)
		}
	}
	if e.Source == SourceCIFixture && e.EvidenceKind != KindFixtureOnly {
		return fmt.Errorf("ci-fixture source requires fixture-only evidenceKind")
	}
	if e.Source == SourceUnixProbe && e.OS == "windows" {
		return fmt.Errorf("unix-probe evidence cannot target windows")
	}
	if e.Source == SourceWindowsProbe && e.OS != "windows" {
		return fmt.Errorf("windows-probe evidence must target windows")
	}
	if e.EvidenceKind != KindRealHostBundle && strings.TrimSpace(e.BundleJustification) != "" {
		return fmt.Errorf("bundleJustification is only valid with real-host-bundle evidence")
	}

	for _, path := range e.ObservedPaths {
		if err := validateObservedPath(path); err != nil {
			return fmt.Errorf("observedPaths: %w", err)
		}
	}
	for field, value := range map[string]string{
		"surface":             e.Surface,
		"os":                  e.OS,
		"appVersion":          e.AppVersion,
		"observedAt":          e.ObservedAt,
		"artifactRef":         e.ArtifactRef,
		"runId":               e.RunID,
		"notes":               e.Notes,
		"bundleJustification": e.BundleJustification,
	} {
		if err := checkPrivacy(field, value); err != nil {
			return err
		}
	}
	return nil
}

func validateObservedPath(path string) error {
	if path == "" || len(path) > maxObservedPathLen {
		return fmt.Errorf("path template must be 1..%d chars", maxObservedPathLen)
	}
	if strings.Contains(path, "..") {
		return fmt.Errorf("path template %q contains traversal", path)
	}
	if strings.HasPrefix(path, "/") || strings.HasPrefix(path, `\`) || driveAbsRe.MatchString(path) {
		return fmt.Errorf("path template %q must be relative or home/env-rooted", path)
	}
	if !pathTemplateRe.MatchString(path) {
		return fmt.Errorf("path template %q contains disallowed characters", path)
	}
	if !(strings.HasPrefix(path, "~") || strings.HasPrefix(path, "$") ||
		strings.HasPrefix(path, "%") || strings.HasPrefix(path, "<") ||
		strings.HasPrefix(path, "{")) {
		return fmt.Errorf("path template %q must begin with a redacted root placeholder", path)
	}
	return checkPrivacy("observedPaths", path)
}

func checkPrivacy(field, value string) error {
	if strings.ContainsAny(value, "\r\n\t") {
		return fmt.Errorf("%s contains control characters", field)
	}
	switch {
	case emailRe.MatchString(value):
		return fmt.Errorf("%s contains an email address", field)
	case privateUnixPathRe.MatchString(value), privateWindowsPathRe.MatchString(value), fileURLRe.MatchString(value):
		return fmt.Errorf("%s contains a private absolute path or file URL", field)
	case pemRe.MatchString(value):
		return fmt.Errorf("%s contains a private key marker", field)
	case tokenPrefixRe.MatchString(value), bearerRe.MatchString(value), secretAssignRe.MatchString(value), jwtRe.MatchString(value):
		return fmt.Errorf("%s contains secret-shaped material", field)
	}
	return nil
}

// Summary computes per-OS status counts plus evidence kind/source totals.
func (m Manifest) Summary() Summary {
	summary := Summary{
		Entries:      len(m.Entries),
		Status:       make(map[string]StatusCounts, len(SupportedOS)),
		EvidenceKind: make(map[string]int),
		Sources:      make(map[string]int),
	}
	for _, osName := range SupportedOS {
		summary.Status[osName] = StatusCounts{}
	}
	for _, e := range m.Entries {
		counts := summary.Status[e.OS]
		switch e.Status {
		case StatusVerified:
			counts.Verified++
		case StatusPartial:
			counts.Partial++
		default:
			counts.Unverified++
		}
		summary.Status[e.OS] = counts
		summary.EvidenceKind[e.EvidenceKind]++
		summary.Sources[e.Source]++
	}
	return summary
}

// Statuses returns a defensive surface -> OS -> status map.
func (m Manifest) Statuses() map[string]map[string]string {
	out := make(map[string]map[string]string, len(m.Entries))
	for _, e := range m.Entries {
		if out[e.Surface] == nil {
			out[e.Surface] = make(map[string]string)
		}
		out[e.Surface][e.OS] = e.Status
	}
	return out
}

// EntryFor returns the evidence entry for a surface and OS.
func (m Manifest) EntryFor(surface, osName string) (Entry, bool) {
	for _, e := range m.Entries {
		if e.Surface == surface && e.OS == osName {
			return e, true
		}
	}
	return Entry{}, false
}
