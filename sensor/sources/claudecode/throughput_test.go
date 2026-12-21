package claudecode

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aperture-security/aperture/sensor/sources"
)

func largeTranscript(turns, callsPerTurn int) []byte {
	var b strings.Builder
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	user, _ := json.Marshal(map[string]any{
		"type": "user", "sessionId": "throughput-session",
		"timestamp": start.Format(time.RFC3339),
		"message":   map[string]any{"role": "user", "content": "run throughput fixture"},
	})
	b.Write(user)
	b.WriteByte('\n')
	for i := 0; i < turns; i++ {
		content := make([]map[string]any, 0, callsPerTurn)
		for j := 0; j < callsPerTurn; j++ {
			content = append(content, map[string]any{
				"type": "tool_use", "id": fmt.Sprintf("toolu_%d_%d", i, j),
				"name":  "Bash",
				"input": map[string]any{"command": fmt.Sprintf("echo fixture-%d-%d > /tmp/out-%d", i, j, j)},
			})
		}
		line, _ := json.Marshal(map[string]any{
			"type": "assistant", "sessionId": "throughput-session",
			"uuid":      fmt.Sprintf("u-%d", i),
			"requestId": fmt.Sprintf("req-%d", i),
			"timestamp": start.Add(time.Duration(i) * time.Second).Format(time.RFC3339),
			"message": map[string]any{
				"id": fmt.Sprintf("msg-%d", i), "model": "claude-sonnet-4-5",
				"usage":   map[string]any{"input_tokens": 10, "output_tokens": 5},
				"content": content,
			},
		})
		b.Write(line)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func TestScanThroughputGuard(t *testing.T) {
	const turns = 500
	const callsPerTurn = 4
	const wantActions = turns * callsPerTurn
	dir := filepath.Join(t.TempDir(), "projects", "throughput")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fp := filepath.Join(dir, "throughput.jsonl")
	if err := os.WriteFile(fp, largeTranscript(turns, callsPerTurn), 0o600); err != nil {
		t.Fatal(err)
	}
	diag := sources.NewDiagnostics()
	start := time.Now()
	s := parseFile(fp, attr(), diag)
	elapsed := time.Since(start)
	if s == nil || len(s.Actions) != wantActions {
		got := 0
		if s != nil {
			got = len(s.Actions)
		}
		t.Fatalf("parsed actions=%d want %d", got, wantActions)
	}
	if items := diag.List(); len(items) != 0 {
		t.Fatalf("large valid transcript produced diagnostics: %+v", items)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("scan throughput guard exceeded: %d actions took %v (limit 5s)", wantActions, elapsed)
	}
	t.Logf("scanned %d actions in %v", wantActions, elapsed)
}

func BenchmarkClaudeParseFile(b *testing.B) {
	fp := filepath.Join(b.TempDir(), "throughput.jsonl")
	if err := os.WriteFile(fp, largeTranscript(100, 4), 0o600); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s := parseFile(fp, attr(), nil)
		if s == nil || len(s.Actions) != 400 {
			b.Fatalf("parse failed: sessions=%v", s)
		}
	}
}
