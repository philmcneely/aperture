package verification_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aperture-security/aperture/sensor/capabilities"
	"github.com/aperture-security/aperture/sensor/verification"
)

func loadBaseline(t *testing.T) (verification.Manifest, []string) {
	t.Helper()
	m, err := verification.LoadFile(filepath.Join("..", "capabilities", "verification_evidence.json"))
	if err != nil {
		t.Fatal(err)
	}
	list := capabilities.All()
	known := make([]string, len(list))
	for i, s := range list {
		known[i] = s.Agent
	}
	if err := m.Validate(known, verification.SupportedOS); err != nil {
		t.Fatalf("baseline manifest invalid: %v", err)
	}
	return m, known
}

func cloneManifest(m verification.Manifest) verification.Manifest {
	out := verification.Manifest{SchemaVersion: m.SchemaVersion, Entries: make([]verification.Entry, len(m.Entries))}
	for i, e := range m.Entries {
		out.Entries[i] = e
		if e.ObservedPaths != nil {
			out.Entries[i].ObservedPaths = make([]string, len(e.ObservedPaths))
			copy(out.Entries[i].ObservedPaths, e.ObservedPaths)
		}
	}
	return out
}

func findEntry(t *testing.T, m *verification.Manifest, surface, osName string) *verification.Entry {
	t.Helper()
	for i := range m.Entries {
		if m.Entries[i].Surface == surface && m.Entries[i].OS == osName {
			return &m.Entries[i]
		}
	}
	t.Fatalf("entry %s/%s not found", surface, osName)
	return nil
}

func TestBaselineManifestValidatesAndMatchesRegistry(t *testing.T) {
	m, _ := loadBaseline(t)
	if len(m.Entries) != 168 {
		t.Fatalf("expected 168 entries, got %d", len(m.Entries))
	}
	summary := m.Summary()
	if got := summary.Status["darwin"]; got.Verified != 33 || got.Partial != 21 || got.Unverified != 2 {
		t.Fatalf("darwin baseline drifted: %+v", got)
	}
	if got := summary.Status["linux"]; got.Verified != 33 || got.Partial != 21 || got.Unverified != 2 {
		t.Fatalf("linux baseline drifted: %+v", got)
	}
	if got := summary.Status["windows"]; got.Verified != 0 || got.Partial != 35 || got.Unverified != 21 {
		t.Fatalf("windows baseline drifted: %+v", got)
	}
	if summary.EvidenceKind[verification.KindRealHostSession] != 66 ||
		summary.EvidenceKind[verification.KindRealHostBundle] != 77 ||
		summary.EvidenceKind[verification.KindFixtureOnly] != 0 ||
		summary.EvidenceKind[verification.KindNone] != 25 {
		t.Fatalf("unexpected evidence kind baseline: %+v", summary.EvidenceKind)
	}

	for _, s := range capabilities.All() {
		for _, osName := range verification.SupportedOS {
			e, ok := m.EntryFor(s.Agent, osName)
			if !ok {
				t.Fatalf("missing manifest entry %s/%s", s.Agent, osName)
			}
			if s.OSVerification[osName] != e.Status {
				t.Fatalf("%s/%s registry status %q != manifest %q", s.Agent, osName, s.OSVerification[osName], e.Status)
			}
			if e.Status == verification.StatusVerified &&
				e.EvidenceKind != verification.KindRealHostSession && e.EvidenceKind != verification.KindRealHostBundle {
				t.Fatalf("%s/%s verified without real-host evidence", s.Agent, osName)
			}
		}
	}
}

func TestVerifiedRequiresRealHostEvidenceOrJustifiedBundle(t *testing.T) {
	base, known := loadBaseline(t)
	validJustification := "real host bundle observed and parsed by the session parser; session file layout differed from fixture"

	t.Run("fixture-only verified is rejected", func(t *testing.T) {
		m := cloneManifest(base)
		e := findEntry(t, &m, "claude-code", "darwin")
		e.Status = verification.StatusVerified
		e.EvidenceKind = verification.KindFixtureOnly
		e.Source = verification.SourceCIFixture
		if err := m.Validate(known, verification.SupportedOS); err == nil {
			t.Fatal("expected fixture-only verified entry to fail validation")
		}
	})
	t.Run("unjustified real-host-bundle verified is rejected", func(t *testing.T) {
		m := cloneManifest(base)
		e := findEntry(t, &m, "claude-code", "darwin")
		e.Status = verification.StatusVerified
		e.EvidenceKind = verification.KindRealHostBundle
		e.Source = verification.SourceManualLab
		e.BundleJustification = ""
		if err := m.Validate(known, verification.SupportedOS); err == nil {
			t.Fatal("expected unjustified real-host-bundle verified entry to fail validation")
		}
	})
	t.Run("justified real-host-bundle verified is accepted", func(t *testing.T) {
		m := cloneManifest(base)
		e := findEntry(t, &m, "claude-code", "darwin")
		e.Status = verification.StatusVerified
		e.EvidenceKind = verification.KindRealHostBundle
		e.Source = verification.SourceManualLab
		e.BundleJustification = validJustification
		if err := m.Validate(known, verification.SupportedOS); err != nil {
			t.Fatalf("justified real-host-bundle verified entry rejected: %v", err)
		}
	})
	t.Run("partial fixture-only is rejected", func(t *testing.T) {
		m := cloneManifest(base)
		e := findEntry(t, &m, "kimi-code", "darwin")
		e.Status = verification.StatusPartial
		e.EvidenceKind = verification.KindFixtureOnly
		e.Source = verification.SourceCIFixture
		if err := m.Validate(known, verification.SupportedOS); err == nil {
			t.Fatal("expected partial fixture-only entry to fail validation")
		}
	})
	t.Run("fixture-only stays unverified", func(t *testing.T) {
		m := cloneManifest(base)
		e := findEntry(t, &m, "windsurf", "darwin")
		e.EvidenceKind = verification.KindFixtureOnly
		e.Source = verification.SourceCIFixture
		e.ObservedPaths = []string{}
		if err := m.Validate(known, verification.SupportedOS); err != nil {
			t.Fatalf("fixture-only unverified entry rejected: %v", err)
		}
	})
	t.Run("verified needs observed paths", func(t *testing.T) {
		m := cloneManifest(base)
		e := findEntry(t, &m, "claude-code", "linux")
		e.ObservedPaths = []string{}
		if err := m.Validate(known, verification.SupportedOS); err == nil {
			t.Fatal("expected verified entry without observedPaths to fail validation")
		}
	})
}

func TestManifestRejectsPrivatePathsEmailsAndSecrets(t *testing.T) {
	base, known := loadBaseline(t)
	cases := []struct {
		name   string
		mutate func(*verification.Entry)
	}{
		{"email in notes", func(e *verification.Entry) { e.Notes = "observed by alice@example.com" }},
		{"unix private path in notes", func(e *verification.Entry) { e.Notes = "read /Users/alice/.claude/projects" }},
		{"home private path in notes", func(e *verification.Entry) { e.Notes = "read /home/alice/.config/agent" }},
		{"windows private path in notes", func(e *verification.Entry) { e.Notes = "read C:\\Users\\alice\\AppData\\Local" }},
		{"file url in notes", func(e *verification.Entry) { e.Notes = "see file:///tmp/evidence" }},
		{"github token in notes", func(e *verification.Entry) { e.Notes = "token ghp_abcdefghijklmnopqrstuvwxyz0123456789" }},
		{"password assignment in notes", func(e *verification.Entry) { e.Notes = "password=supersecret123" }},
		{"bearer secret in notes", func(e *verification.Entry) { e.Notes = "Bearer abcdefghijklmnopqrstuvwxyz" }},
		{"private key marker in notes", func(e *verification.Entry) { e.Notes = "-----BEGIN PRIVATE KEY-----" }},
		{"absolute observed path", func(e *verification.Entry) { e.ObservedPaths = []string{"/Users/alice/.claude"} }},
		{"traversal observed path", func(e *verification.Entry) { e.ObservedPaths = []string{"~/.claude/../secret"} }},
		{"drive absolute observed path", func(e *verification.Entry) { e.ObservedPaths = []string{"C:\\Users\\alice\\.claude"} }},
		{"email in artifactRef", func(e *verification.Entry) { e.ArtifactRef = "alice@example.com" }},
		{"secret in runId", func(e *verification.Entry) { e.RunID = "ghp_abcdefghijklmnopqrstuvwxyz0123456789" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := cloneManifest(base)
			tc.mutate(findEntry(t, &m, "claude-code", "darwin"))
			if err := m.Validate(known, verification.SupportedOS); err == nil {
				t.Fatalf("expected privacy rejection for %s", tc.name)
			}
		})
	}
}

func TestManifestShapeAndStrictParsing(t *testing.T) {
	base, known := loadBaseline(t)

	m := cloneManifest(base)
	findEntry(t, &m, "claude-code", "darwin").Status = "probable"
	if err := m.Validate(known, verification.SupportedOS); err == nil {
		t.Fatal("expected invalid status rejection")
	}

	m = cloneManifest(base)
	findEntry(t, &m, "claude-code", "darwin").ObservedAt = "yesterday"
	if err := m.Validate(known, verification.SupportedOS); err == nil {
		t.Fatal("expected invalid observedAt rejection")
	}

	m = cloneManifest(base)
	findEntry(t, &m, "claude-code", "darwin").Source = verification.SourceWindowsProbe
	if err := m.Validate(known, verification.SupportedOS); err == nil {
		t.Fatal("expected source/OS mismatch rejection")
	}

	m = cloneManifest(base)
	m.Entries = append(m.Entries[:0], m.Entries[:len(m.Entries)-1]...)
	if err := m.Validate(known, verification.SupportedOS); err == nil || !strings.Contains(err.Error(), "missing verification evidence") {
		t.Fatalf("expected missing entry rejection, got %v", err)
	}

	m = cloneManifest(base)
	m.Entries = append(m.Entries, m.Entries[0])
	if err := m.Validate(known, verification.SupportedOS); err == nil || !strings.Contains(err.Error(), "duplicate evidence") {
		t.Fatalf("expected duplicate rejection, got %v", err)
	}

	m = cloneManifest(base)
	m.Entries[0].Surface = "not-a-surface"
	if err := m.Validate(known, verification.SupportedOS); err == nil || !strings.Contains(err.Error(), "unknown surface") {
		t.Fatalf("expected unknown surface rejection, got %v", err)
	}

	if _, err := verification.Parse([]byte(`{"schemaVersion":1,"entries":[],"extra":true}`)); err == nil {
		t.Fatal("expected unknown-field rejection")
	}
	if _, err := verification.Parse([]byte(`{"schemaVersion":1,"entries":[]} trailing`)); err == nil {
		t.Fatal("expected trailing-data rejection")
	}
}

func TestWatchReportsStalenessDriftAndProbeFailures(t *testing.T) {
	m, _ := loadBaseline(t)
	baseTime := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)

	report, err := verification.Watch(m, verification.WatchOptions{Now: baseTime})
	if err != nil {
		t.Fatal(err)
	}
	if !report.OK || len(report.Stale) != 0 || len(report.AppVersionDrift) != 0 || len(report.ProbeFailures) != 0 {
		t.Fatalf("fresh baseline should be OK: %+v", report)
	}
	if report.MissingAppVersion == 0 {
		t.Fatal("expected unrecorded baseline app versions to be counted")
	}

	report, err = verification.Watch(m, verification.WatchOptions{Now: baseTime.Add(181 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if report.OK || len(report.Stale) != len(m.Entries) {
		t.Fatalf("expected all entries stale after 181 days: stale=%d ok=%v", len(report.Stale), report.OK)
	}
	if report.Stale[0].AgeDays < 180 {
		t.Fatalf("unexpected stale age: %+v", report.Stale[0])
	}

	drifted := cloneManifest(m)
	findEntry(t, &drifted, "claude-code", "darwin").AppVersion = "2.1.0"
	report, err = verification.Watch(drifted, verification.WatchOptions{
		Now:             baseTime,
		CurrentVersions: map[string]map[string]string{"claude-code": {"darwin": "3.0.0"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.OK || len(report.AppVersionDrift) != 1 || report.AppVersionDrift[0].Surface != "claude-code" {
		t.Fatalf("expected major-version drift: %+v", report)
	}
	report, err = verification.Watch(drifted, verification.WatchOptions{
		Now:             baseTime,
		CurrentVersions: map[string]map[string]string{"claude-code": {"darwin": "2.9.0"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !report.OK || len(report.AppVersionDrift) != 0 {
		t.Fatalf("same major version should not drift: %+v", report)
	}

	report, err = verification.Watch(m, verification.WatchOptions{
		Now:           baseTime,
		ProbeFailures: []verification.ProbeFailure{{Name: "unix-path-probe-linux", Status: "failure"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.OK || len(report.ProbeFailures) != 1 {
		t.Fatalf("expected probe failure to mark report not OK: %+v", report)
	}
}

func TestParseCurrentVersionsAndProbeStatuses(t *testing.T) {
	versions, err := verification.ParseCurrentVersions([]byte(`{"claude-code":"2.3.1","codex":{"darwin":"0.50.0","linux":"0.50.1"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if versions["claude-code"]["windows"] != "2.3.1" || versions["codex"]["linux"] != "0.50.1" {
		t.Fatalf("unexpected parsed versions: %+v", versions)
	}
	if _, err := verification.ParseCurrentVersions([]byte(`{"claude-code":{"solaris":"1.0"}}`)); err == nil {
		t.Fatal("expected unsupported OS rejection")
	}

	failed, err := verification.ParseProbeStatuses([]byte(`{"probes":[{"name":"unix-path-probe-linux","status":"success"},{"name":"windows-probe","status":"failure","runId":"42"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(failed) != 1 || failed[0].Name != "windows-probe" {
		t.Fatalf("unexpected failed probes: %+v", failed)
	}
	if _, err := verification.ParseProbeStatuses([]byte(`{"probes":[{"name":"x","status":"weird"}]}`)); err == nil {
		t.Fatal("expected invalid probe status rejection")
	}

	if major, ok := verification.MajorVersion("v2.61.0"); !ok || major != 2 {
		t.Fatalf("major parse failed: %d %v", major, ok)
	}
	if _, ok := verification.MajorVersion("unrecorded"); ok {
		t.Fatal("unrecorded must not parse as a major version")
	}
}
