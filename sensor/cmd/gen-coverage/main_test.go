package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func normalizeLineEndings(data []byte) []byte {
	return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
}

func TestGeneratedCoverageArtifactsAreCurrent(t *testing.T) {
	root, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	files, err := renderAll()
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
