package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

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
		if !bytes.Equal(got, want) {
			t.Fatalf("%s is stale; run `go run ./cmd/gen-coverage -write` from sensor/", rel)
		}
	}
}
