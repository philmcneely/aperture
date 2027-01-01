package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/aperture-security/aperture/sensor/verification"
)

func normalizeLineEndings(data []byte) []byte {
	return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
}

func TestGeneratedCoverageArtifactsAreCurrent(t *testing.T) {
	root, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	files, err := renderAll(root)
	if err != nil {
		t.Fatal(err)
	}
	for rel, want := range files {
		got, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("missing generated file %s: %v", rel, err)
		}
		if !bytes.Equal(normalizeLineEndings(got), normalizeLineEndings(want)) {
			t.Fatalf("%s is stale; run `go run ./cmd/gen-coverage -write` from sensor/", rel)
		}
	}
}

func TestGeneratedArtifactsContainNoPrivateData(t *testing.T) {
	root, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	files, err := renderAll(root)
	if err != nil {
		t.Fatal(err)
	}
	patterns := map[string]*regexp.Regexp{
		"email":        regexp.MustCompile(`(?i)[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}`),
		"private path": regexp.MustCompile(`(?i)(^|[^a-z0-9])/(users|home|private/(var|tmp|etc))/|[a-z]:\\users\\`),
		"token":        regexp.MustCompile(`(?i)\b(?:ghp|gho|ghu|ghs|ghr)_[a-z0-9]{20,}\b|\bgithub_pat_[a-z0-9_]{20,}\b|\bAKIA[0-9A-Z]{16}\b|\bsk-[a-z0-9_-]{20,}\b`),
		"bearer":       regexp.MustCompile(`(?i)\bBearer\s+[a-z0-9._~+/-]{16,}`),
	}
	for rel, data := range files {
		for name, re := range patterns {
			if loc := re.Find(data); loc != nil {
				t.Errorf("%s contains %s-shaped data: %q", rel, name, loc)
			}
		}
	}
}

func TestBaselineVerificationCountsReproduceExactly(t *testing.T) {
	root, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := loadManifest(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Entries) != 168 {
		t.Fatalf("expected 168 evidence entries, got %d", len(manifest.Entries))
	}
	summary := manifest.Summary()
	if got := summary.Status["darwin"]; got.Verified != 37 || got.Partial != 17 || got.Unverified != 2 {
		t.Fatalf("darwin baseline drifted: %+v", got)
	}
	if got := summary.Status["linux"]; got.Verified != 37 || got.Partial != 17 || got.Unverified != 2 {
		t.Fatalf("linux baseline drifted: %+v", got)
	}
	if got := summary.Status["windows"]; got.Verified != 0 || got.Partial != 35 || got.Unverified != 21 {
		t.Fatalf("windows baseline drifted: %+v", got)
	}

	doc := contract(manifest)
	if doc.Summary.Surfaces != 56 || doc.Summary.Forensic != 56 || doc.Summary.Live != 49 ||
		doc.Summary.PreAction != 49 || doc.Summary.Managed != 10 || doc.Summary.Verified != 5 ||
		doc.Summary.Unverified != 51 || doc.Summary.Unsupported != 7 {
		t.Fatalf("coverage summary drifted: %+v", doc.Summary)
	}
	seen := 0
	for _, surface := range doc.Surfaces {
		for _, osName := range verification.SupportedOS {
			if got := surface.OSVerification[osName]; got == "" {
				t.Fatalf("%s missing derived OS status for %s", surface.Agent, osName)
			}
			seen++
		}
	}
	if seen != 168 {
		t.Fatalf("expected 168 derived OS statuses, got %d", seen)
	}
}
