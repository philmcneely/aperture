package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/rules"
)

func TestScanAcquiredRootReadsCopiedLayoutAndRestoresHome(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, ".claude", "projects", "demo")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture := `{"type":"user","sessionId":"acquired-1","timestamp":"2026-12-19T10:00:00Z","message":{"role":"user","content":"hi"}}` + "\n" +
		`{"type":"assistant","sessionId":"acquired-1","uuid":"u1","requestId":"r1","timestamp":"2026-12-19T10:00:05Z","message":{"id":"m1","model":"claude","usage":{"input_tokens":1,"output_tokens":1},"content":[{"type":"tool_use","name":"Bash","input":{"command":"ls"}}]}}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "s1.jsonl"), []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	before := os.Getenv("HOME")
	sessions, _, err := scanAcquiredRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	if after := os.Getenv("HOME"); after != before {
		t.Fatalf("HOME not restored: %q != %q", after, before)
	}
	if len(sessions) != 1 || sessions[0].Attribution.ToolSlug != "claude-code" || len(sessions[0].Actions) != 1 {
		t.Fatalf("acquired scan wrong: %+v", sessions)
	}
}

func TestLoadCaseInputsScanEnvelope(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "contract", "events", "batch-valid-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	batch, err := contract.LoadBatch(filepath.Join("..", "..", "..", "contract", "events", "batch-valid-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var asAny any
	_ = json.Unmarshal(raw, &asAny)
	findings := []rules.LocalFinding{{
		RuleID: "core.destructive_call", RuleVersion: "1.0", Severity: "medium", Title: "x",
		SessionID: batch.Sessions[0].SessionID, EventID: batch.Sessions[0].Actions[0].EventID,
		EventIDs: []string{batch.Sessions[0].Actions[0].EventID},
	}}
	input := map[string]any{"batch": asAny, "findings": findings}
	data, _ := json.Marshal(input)
	path := filepath.Join(t.TempDir(), "scan.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, gotFindings, err := loadCaseInputs([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 || len(sessions[0].Actions) != 7 || len(gotFindings) != 1 {
		t.Fatalf("case input extraction wrong: sessions=%d findings=%d", len(sessions), len(gotFindings))
	}
}
