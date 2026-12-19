package claudecode

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "claude-code:default", ToolSlug: "claude-code",
	}
}

func writeTranscript(t *testing.T, lines ...string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".claude", "projects", "-test-proj")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fp := filepath.Join(dir, "sess-1.jsonl")
	if err := os.WriteFile(fp, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	return fp
}

func TestScanDedupsStreamingReemissions(t *testing.T) {
	// Same requestId emitted twice (streaming chunks): usage identical,
	// second chunk carries MORE tool calls. Must yield ONE turn with the
	// fullest call set — not doubled tokens.
	writeTranscript(t,
		`{"type":"user","sessionId":"s1","timestamp":"2026-12-01T10:00:00Z","message":{"role":"user","content":"do the thing"}}`,
		`{"type":"assistant","sessionId":"s1","uuid":"u1","requestId":"req_1","timestamp":"2026-12-01T10:00:05Z","message":{"id":"msg_1","model":"claude-sonnet-4-5","usage":{"input_tokens":100,"output_tokens":50,"cache_read_input_tokens":900},"content":[{"type":"tool_use","name":"Bash","input":{"command":"ls"}}]}}`,
		`{"type":"assistant","sessionId":"s1","uuid":"u2","requestId":"req_1","timestamp":"2026-12-01T10:00:05Z","message":{"id":"msg_1","model":"claude-sonnet-4-5","usage":{"input_tokens":100,"output_tokens":50,"cache_read_input_tokens":900},"content":[{"type":"tool_use","name":"Bash","input":{"command":"ls"}},{"type":"tool_use","name":"Read","input":{"file_path":"/tmp/x"}}]}}`,
	)
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 {
		t.Fatalf("expected 1 session, got %d", len(sessions))
	}
	s := sessions[0]
	if len(s.Turns) != 1 {
		t.Fatalf("re-emissions must collapse to 1 turn, got %d", len(s.Turns))
	}
	if s.Turns[0].InputTokens != 100 || s.Turns[0].CacheReadTokens != 900 {
		t.Fatalf("tokens doubled: %+v", s.Turns[0])
	}
	if len(s.Actions) != 2 {
		t.Fatalf("fullest chunk must win (2 calls), got %d", len(s.Actions))
	}
	if s.Actions[0].EventType != "command.exec" || s.Actions[0].SourceType != "artifact" ||
		s.Actions[0].SourceRef == nil || s.Actions[0].SourceRef.SourcePath == "" {
		t.Fatalf("normalized action metadata/provenance missing: %+v", s.Actions[0])
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 2, Attribution: attr(),
		PushedAt: s.StartedAt, Sessions: []contract.Session{s},
	}); err != nil {
		t.Fatal("emitted session must pass schema:", err)
	}
}

func TestBedrockProviderDetection(t *testing.T) {
	writeTranscript(t,
		`{"type":"assistant","sessionId":"s2","uuid":"u1","timestamp":"2026-12-01T10:00:05Z","message":{"id":"msg_bdrk_1","model":"claude","usage":{"input_tokens":1,"output_tokens":1},"content":[]}}`,
	)
	sessions, _ := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if len(sessions) != 1 || sessions[0].Turns[0].ModelProvider != "anthropic-bedrock" {
		t.Fatalf("bedrock detection failed: %+v", sessions)
	}
}

func TestSecretRedactedInActions(t *testing.T) {
	secret := "ghp_" + strings.Repeat("Q", 36)
	writeTranscript(t,
		`{"type":"assistant","sessionId":"s3","uuid":"u1","timestamp":"2026-12-01T10:00:05Z","message":{"id":"msg_1","usage":{"input_tokens":1,"output_tokens":1},"content":[{"type":"tool_use","name":"Bash","input":{"command":"export T=`+secret+`"}}]}}`,
	)
	sessions, _ := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if len(sessions) != 1 || len(sessions[0].Actions) != 1 {
		t.Fatal("expected one action")
	}
	if strings.Contains(sessions[0].Actions[0].Input, secret) {
		t.Fatal("raw secret escaped the adapter")
	}
}

func TestMalformedLinesSkipped(t *testing.T) {
	writeTranscript(t,
		`not json at all`,
		`{"type":"assistant","sessionId":"s4","uuid":"u1","timestamp":"2026-12-01T10:00:05Z","message":{"id":"m","usage":{"input_tokens":5,"output_tokens":5},"content":[]}}`,
		`{"broken":`,
	)
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("malformed lines must be skipped: %v %d", err, len(sessions))
	}
}
