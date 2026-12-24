package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aperture-security/aperture/sensor/capabilities"
	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/hooksinstall"
	"github.com/aperture-security/aperture/sensor/push"
	"github.com/aperture-security/aperture/sensor/sources"
)

func TestBuildCoverageTelemetryJoinsRegistryAndDiagnostics(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sess := contract.Session{
		SessionID: "sess_cov_test", ExternalSessionID: "ext-1",
		Attribution: contract.Attribution{ToolSlug: "claude-code", AgentID: "claude-code:default", MachineID: "m_test", UserEmail: "u@example.com", Hostname: "h"},
		StartedAt:   "2026-12-20T10:00:00Z", EndedAt: "2026-12-20T10:00:10Z",
		Actions: []contract.ActionEvent{
			{EventID: "e1", SessionID: "sess_cov_test", Seq: 0, TS: "2026-12-20T10:00:01Z", ToolName: "Bash", Kind: "bash", ToolClass: "write"},
			{EventID: "e2", SessionID: "sess_cov_test", Seq: 1, TS: "2026-12-20T10:00:05Z", ToolName: "Read", Kind: "read", ToolClass: "read"},
		},
	}
	batch := &contract.IngestBatch{Sessions: []contract.Session{sess}}
	d := sources.NewDiagnostics()
	d.AddCount("malformed-jsonl-line", 3, "malformed JSONL lines skipped")
	rows := buildCoverageTelemetry(batch, map[string]*sources.Diagnostics{"claude-code": d})
	if len(rows) != len(capabilities.All()) {
		t.Fatalf("coverage rows = %d want %d", len(rows), len(capabilities.All()))
	}
	byAgent := map[string]int{}
	for i, row := range rows {
		byAgent[row.Agent] = i
	}
	row := rows[byAgent["claude-code"]]
	if !row.Detected || row.Sessions != 1 || row.Events != 2 || row.LastObservedAt != "2026-12-20T10:00:05Z" {
		t.Fatalf("claude-code telemetry wrong: %+v", row)
	}
	if len(row.Diagnostics) != 1 || row.Diagnostics[0].Kind != "malformed-jsonl-line" || row.Diagnostics[0].Count != 3 {
		t.Fatalf("diagnostics wrong: %+v", row.Diagnostics)
	}
	// Undetected surfaces are explicitly present.
	if rows[byAgent["codex"]].Detected {
		t.Fatalf("codex should not be detected in empty home: %+v", rows[byAgent["codex"]])
	}
}

func TestBuildCoverageTelemetryReportsDegradedInstalledHook(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	settings := filepath.Join(home, ".claude", "settings.json")
	tokenFile := filepath.Join(home, ".aperture", "enforce.token")
	if err := hooksinstall.InstallClaude(settings, "http://127.0.0.1:8790", tokenFile); err != nil {
		t.Fatal(err)
	}
	rows := buildCoverageTelemetry(&contract.IngestBatch{}, nil)
	var claudeRow *push.CoverageIntegration
	for i := range rows {
		if rows[i].Agent == "claude-code" {
			claudeRow = &rows[i]
			break
		}
	}
	if claudeRow == nil || !claudeRow.HookInstalled {
		t.Fatalf("installed claude hook missing from coverage telemetry: %+v", claudeRow)
	}
	found := false
	for _, d := range claudeRow.Diagnostics {
		if d.Kind == "hook-status-warning" && d.Count == 1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("degraded hook diagnostic missing: %+v", claudeRow.Diagnostics)
	}
}

func TestBuildCoverageTelemetrySharesCursorHookAcrossIDEAndCLI(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	hooksPath := filepath.Join(home, ".cursor", "hooks.json")
	tokenDir := filepath.Join(home, ".aperture")
	if err := os.MkdirAll(tokenDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(tokenDir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("coverage-cursor-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := hooksinstall.InstallCursor(hooksPath, "http://127.0.0.1:8790", tokenFile); err != nil {
		t.Fatal(err)
	}
	rows := buildCoverageTelemetry(&contract.IngestBatch{}, nil)
	byAgent := map[string]push.CoverageIntegration{}
	for _, row := range rows {
		byAgent[row.Agent] = row
	}
	for _, agent := range []string{"cursor", "cursor-cli"} {
		row, ok := byAgent[agent]
		if !ok || !row.HookInstalled {
			t.Fatalf("%s should reflect the shared installed Cursor hook: %+v", agent, row)
		}
	}
}

func TestSourceMalformedJSONLDiagnostics(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fixture.jsonl")
	data := "{\"a\":1}\nnot-json\n{\"b\":2}\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	d := sources.NewDiagnostics()
	count := 0
	if err := sources.EachLineWithDiagnostics(path, d, func(m map[string]any) bool {
		count++
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("valid lines = %d", count)
	}
	items := d.List()
	if len(items) != 1 || items[0].Kind != "malformed-jsonl-line" || items[0].Count != 1 {
		t.Fatalf("diagnostics = %+v", items)
	}
	if strings.Contains(items[0].Message, "not-json") {
		t.Fatal("diagnostic message leaked raw content")
	}
}
