package qwen

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "qwen-code:default", ToolSlug: "qwen-code",
	}
}

func sec(ch byte) string {
	return "ghp_" + strings.Repeat(string(ch), 36)
}

func diagCount(diag *sources.Diagnostics, kind string) int {
	for _, d := range diag.List() {
		if d.Kind == kind {
			return d.Count
		}
	}
	return 0
}

func validateV2(t *testing.T, sessions []contract.Session) {
	t.Helper()
	for _, s := range sessions {
		if err := contract.Validate(&contract.IngestBatch{
			BatchID: "b", SchemaVersion: 2, Attribution: s.Attribution,
			PushedAt: s.StartedAt, Sessions: []contract.Session{s},
		}); err != nil {
			t.Fatalf("schema v2 (%s): %v", s.ExternalSessionID, err)
		}
	}
}

func setupQwenHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("QWEN_HOME", "")
	return home
}

func TestQwenCacheSplitAndPromptScan(t *testing.T) {
	home := setupQwenHome(t)
	dir := filepath.Join(home, ".qwen", "projects", "proj1", "chats")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := sec('Q')
	body := strings.Join([]string{
		`{"sessionId":"qw-1","uuid":"u1","type":"user","timestamp":"2026-12-01T10:00:00Z","gitBranch":"main","message":{"role":"user","parts":[{"text":"key ` + secret + `"}]}}`,
		`{"sessionId":"qw-1","uuid":"u2","type":"assistant","timestamp":"2026-12-01T10:00:05Z","model":"qwen3-coder","usageMetadata":{"promptTokenCount":1000,"cachedContentTokenCount":800,"candidatesTokenCount":100,"thoughtsTokenCount":20}}`,
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "qw-1.jsonl"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	tu := s.Turns[0]
	if tu.InputTokens != 200 || tu.CacheReadTokens != 800 || tu.OutputTokens != 120 {
		t.Fatalf("cache/thoughts split wrong: %+v", tu)
	}
	if s.GitBranch != "main" || len(s.PromptSecrets) == 0 {
		t.Fatalf("attribution/prompt scan: %+v", s)
	}
	validateV2(t, sessions)
}

func TestDeepChatRecordsToolsSubagentsAndDiagnostics(t *testing.T) {
	home := setupQwenHome(t)
	projDir := filepath.Join(home, ".qwen", "projects", "proj1")
	chatsDir := filepath.Join(projDir, "chats")
	if err := os.MkdirAll(chatsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	secretA, secretB, secretC := sec('A'), sec('B'), sec('C')
	secretD, secretE, secretF := sec('D'), sec('E'), sec('F')
	secretG, secretH, secretI := sec('G'), sec('H'), sec('I')
	secretJ, secretK, secretL := sec('J'), sec('K'), sec('L')
	secretM, secretN, secretO := sec('M'), sec('N'), sec('O')

	records := []string{
		`{bad-json`,
		`{"uuid":"u1","sessionId":"ses-deep","timestamp":"2026-12-01T10:00:00Z","type":"user","gitBranch":"main","message":{"role":"user","parts":[{"text":"prompt ` + secretA + `"},{"text":"thought ` + secretB + `","thought":true},{"inlineData":{"mimeType":"image/png","data":"` + secretC + `"}}]}}`,
		`{"uuid":"a1","sessionId":"ses-deep","timestamp":"2026-12-01T10:00:05Z","type":"assistant","model":"qwen3-coder-plus","message":{"role":"model","parts":[{"text":"thinking ` + secretD + `","thought":true},{"text":"assistant text"},{"functionCall":{"id":"call-shell","name":"shell","args":{"command":"rm -rf /tmp/qw","content":"` + secretE + `"}}},{"functionCall":{"id":"call-read","name":"read_file","args":{"path":"/repo/a.go","extra":"` + secretF + `"}}}]},"usageMetadata":{"promptTokenCount":1000,"cachedContentTokenCount":800,"candidatesTokenCount":100,"thoughtsTokenCount":20}}`,
		`{"uuid":"r1","sessionId":"ses-deep","timestamp":"2026-12-01T10:00:07Z","type":"tool_result","message":{"role":"user","parts":[{"functionResponse":{"name":"shell","response":{"output":"out ` + secretG + `","exitCode":7}}}]},"toolCallResult":{"callId":"call-shell","status":"success","durationMs":2000,"resultDisplay":"out"}}`,
		`{"uuid":"r2","sessionId":"ses-deep","timestamp":"2026-12-01T10:00:08Z","type":"tool_result","message":{"role":"user","parts":[{"functionResponse":{"name":"read_file","response":{"output":"file ` + secretH + `"}}}]},"toolCallResult":{"status":"failed","error":{"message":"exit status 2 ` + secretI + `"},"durationMs":50}}`,
		`{"uuid":"a2","sessionId":"ses-deep","timestamp":"2026-12-01T10:00:09Z","type":"assistant","model":"qwen3-coder-plus","message":{"role":"model","parts":[{"functionCall":{"id":"call-fail","name":"shell","args":{"command":"false"}}}]}}`,
		`{"uuid":"r3","sessionId":"ses-deep","timestamp":"2026-12-01T10:00:10Z","type":"tool_result","message":{"role":"user","parts":[{"functionResponse":{"name":"shell","response":{"error":"command exited with status 3"}}}]},"toolCallResult":{"status":"failed","error":{"message":"command exited with status 3"},"resultDisplay":"command exited with status 3"}}`,
		`{"uuid":"a3","sessionId":"ses-deep","timestamp":"2026-12-01T10:00:11Z","type":"assistant","model":"qwen3-coder-plus","message":{"role":"model","parts":[{"functionCall":{"id":"call-cancel","name":"shell","args":{"command":"sleep 99"}}}]}}`,
		`{"uuid":"r4","sessionId":"ses-deep","timestamp":"2026-12-01T10:00:12Z","type":"tool_result","message":{"role":"user","parts":[{"functionResponse":{"name":"shell","response":{"output":"Command running in background"}}}]},"toolCallResult":{"status":"cancelled"}}`,
		`{"uuid":"s1","sessionId":"ses-deep","timestamp":"2026-12-01T10:00:12Z","type":"system","subtype":"chat_compression","message":{"role":"user","parts":[{"text":"compression summary ` + secretJ + `"}]}}`,
		`{"uuid":"u2","sessionId":"ses-deep","timestamp":"2026-12-01T10:00:13Z","type":"user","subtype":"mid_turn_user_message","message":{"role":"user","parts":[{"text":"mid ` + secretK + `"}]}}`,
		`{"uuid":"u3","sessionId":"ses-deep","timestamp":"2026-12-01T10:00:14Z","type":"user","message":{"role":"user","parts":[{"text":"second ` + secretL + `"}]}}`,
		`{"uuid":"a4","sessionId":"ses-deep","timestamp":"2026-12-01T10:00:15Z","type":"assistant","model":"qwen3-coder-plus","message":{"role":"model","parts":[{"text":"final answer"}]}}`,
	}
	if err := os.WriteFile(filepath.Join(chatsDir, "ses-deep.jsonl"), []byte(strings.Join(records, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	// Ledger sidecars are not transcripts.
	if err := os.WriteFile(filepath.Join(chatsDir, "ses-deep.ledger.jsonl"),
		[]byte(`{"type":"user","sessionId":"ledger","message":{"parts":[{"text":"`+secretM+`"}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	subDir := filepath.Join(projDir, "subagents", "ses-deep")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	childRecords := strings.Join([]string{
		`{"uuid":"cu","sessionId":"sub-helper","timestamp":"2026-12-01T10:00:11Z","type":"user","message":{"role":"user","parts":[{"text":"child prompt ` + secretN + `"}]}}`,
		`{"uuid":"ca","sessionId":"sub-helper","timestamp":"2026-12-01T10:00:12Z","type":"assistant","model":"qwen3-coder-plus","message":{"role":"model","parts":[{"functionCall":{"id":"child-call","name":"read_file","args":{"path":"/repo/child.go"}}}]},"usageMetadata":{"promptTokenCount":100,"cachedContentTokenCount":20,"candidatesTokenCount":10}}`,
		`{"uuid":"cr","sessionId":"sub-helper","timestamp":"2026-12-01T10:00:13Z","type":"tool_result","message":{"role":"user","parts":[{"functionResponse":{"name":"read_file","response":{"output":"child output ` + secretO + `"}}}]},"toolCallResult":{"callId":"child-call","status":"success"}}`,
	}, "\n")
	if err := os.WriteFile(filepath.Join(subDir, "agent-helper.jsonl"), []byte(childRecords), 0o600); err != nil {
		t.Fatal(err)
	}

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 2 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if diagCount(diag, "malformed-jsonl-line") != 1 {
		t.Fatalf("malformed diagnostic wrong: %+v", diag.List())
	}
	byID := map[string]contract.Session{}
	for _, s := range sessions {
		byID[s.ExternalSessionID] = s
	}
	root, ok := byID["ses-deep"]
	if !ok || root.StartedAt != "2026-12-01T10:00:00Z" || root.EndedAt != "2026-12-01T10:00:15Z" ||
		root.GitBranch != "main" || root.ParentSessionID != "" || root.SubAgentID != "" {
		t.Fatalf("root metadata wrong: %+v", root)
	}
	if len(root.Turns) != 1 {
		t.Fatalf("root turns=%d want 1: %+v", len(root.Turns), root.Turns)
	}
	turn := root.Turns[0]
	if turn.ModelProvider != "qwen" || turn.ModelSlug != "qwen3-coder-plus" ||
		turn.InputTokens != 200 || turn.OutputTokens != 120 || turn.CacheReadTokens != 800 ||
		turn.CacheWriteTokens != 0 || turn.ToolCallCount == nil || *turn.ToolCallCount != 2 ||
		turn.TS != "2026-12-01T10:00:05Z" {
		t.Fatalf("root turn wrong: %+v", turn)
	}
	if len(root.PromptSecrets) != 3 {
		t.Fatalf("root prompt secrets wrong: %+v", root.PromptSecrets)
	}
	if len(root.Actions) != 8 {
		t.Fatalf("root actions=%d want 8: %+v", len(root.Actions), root.Actions)
	}
	byCall := map[string][]contract.ActionEvent{}
	for _, a := range root.Actions {
		byCall[a.ToolCallID] = append(byCall[a.ToolCallID], a)
	}
	shell := byCall["call-shell"]
	if len(shell) != 2 || shell[0].ToolName != "shell" || shell[0].Kind != "bash" ||
		shell[0].ToolClass != "destructive" || shell[0].Input != "rm -rf /tmp/qw" ||
		shell[0].EventType != "command.exec" ||
		shell[1].EventType != "command.result" || shell[1].ExitCode == nil || *shell[1].ExitCode != 7 ||
		shell[1].DurationMS == nil || *shell[1].DurationMS != 2000 || shell[1].TS != "2026-12-01T10:00:07Z" {
		t.Fatalf("shell call/result wrong: %+v", shell)
	}
	read := byCall["call-read"]
	if len(read) != 2 || read[0].Kind != "read" || read[0].Input != "/repo/a.go" ||
		read[1].EventType != "tool.result" || read[1].ExitCode == nil || *read[1].ExitCode != 1 ||
		read[1].DurationMS == nil || *read[1].DurationMS != 50 {
		t.Fatalf("read call/result wrong: %+v", read)
	}
	fail := byCall["call-fail"]
	if len(fail) != 2 || fail[0].Input != "false" ||
		fail[1].ExitCode == nil || *fail[1].ExitCode != 3 ||
		fail[1].DurationMS == nil || *fail[1].DurationMS != 1000 {
		t.Fatalf("fail call/result wrong: %+v", fail)
	}
	cancel := byCall["call-cancel"]
	if len(cancel) != 2 || cancel[0].Input != "sleep 99" || cancel[1].ExitCode != nil {
		t.Fatalf("cancelled call/result wrong: %+v", cancel)
	}

	child, ok := byID["sub-helper"]
	if !ok || child.ParentSessionID != sources.SessionID("qwen-code", "ses-deep") ||
		child.SubAgentID != "helper" || len(child.PromptSecrets) != 0 {
		t.Fatalf("child lineage/prompt gating wrong: %+v", child)
	}
	if len(child.Turns) != 1 || child.Turns[0].InputTokens != 80 || child.Turns[0].OutputTokens != 10 ||
		child.Turns[0].CacheReadTokens != 20 ||
		len(child.Actions) != 2 || child.Actions[0].Input != "/repo/child.go" ||
		child.Actions[0].SubAgentID != "helper" || child.Actions[1].EventType != "tool.result" ||
		child.Actions[1].ExitCode != nil {
		t.Fatalf("child forensics wrong: %+v", child)
	}

	blob, _ := json.Marshal(sessions)
	for _, bad := range []string{
		secretA, secretB, secretC, secretD, secretE, secretF, secretG, secretH,
		secretI, secretJ, secretK, secretL, secretM, secretN, secretO,
	} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("raw secret leaked: %s", bad[:8])
		}
	}
	for _, content := range []string{
		"prompt ", "thought ", "assistant text", "out ", "file ", "exit status 2",
		"command exited with status 3", "compression summary", "mid ", "second ",
		"final answer", "child prompt", "child output",
	} {
		if strings.Contains(string(blob), content) {
			t.Fatalf("raw content leaked: %q", content)
		}
	}
	validateV2(t, sessions)

	filtered, err := Adapter{}.Scan(sources.ScanOpts{
		Attribution: attr(), SinceMillis: time.Date(2026, 12, 1, 10, 1, 0, 0, time.UTC).UnixMilli(),
	})
	if err != nil || len(filtered) != 0 {
		t.Fatalf("since filter wrong: %v %d", err, len(filtered))
	}
}

func TestQwenHomeLegacyTmpAndSymlinkRefusal(t *testing.T) {
	t.Run("QWEN_HOME legacy tmp", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		qwenHome := t.TempDir()
		t.Setenv("QWEN_HOME", qwenHome)
		dir := filepath.Join(qwenHome, "tmp", "projhash", "chats")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		body := strings.Join([]string{
			`{"sessionId":"legacy-1","uuid":"u1","type":"user","timestamp":"2026-12-01T10:00:00Z","message":{"role":"user","parts":[{"text":"legacy prompt"}]}}`,
			`{"sessionId":"legacy-1","uuid":"a1","type":"assistant","timestamp":"2026-12-01T10:00:05Z","model":"qwen3-coder","usageMetadata":{"promptTokenCount":50,"candidatesTokenCount":5}}`,
		}, "\n")
		if err := os.WriteFile(filepath.Join(dir, "legacy-1.jsonl"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
		if err != nil || len(sessions) != 1 || sessions[0].ExternalSessionID != "legacy-1" ||
			sessions[0].Turns[0].InputTokens != 50 || sessions[0].Turns[0].OutputTokens != 5 {
			t.Fatalf("legacy tmp scan: %v %+v", err, sessions)
		}
		if !(Adapter{}).Discover() {
			t.Fatal("Discover must report QWEN_HOME projects/tmp root")
		}
		validateV2(t, sessions)
	})

	t.Run("symlinked chat file refused", func(t *testing.T) {
		home := setupQwenHome(t)
		dir := filepath.Join(home, ".qwen", "projects", "proj1", "chats")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		real := filepath.Join(t.TempDir(), "real.jsonl")
		if err := os.WriteFile(real, []byte(`{"sessionId":"x","uuid":"u","type":"user","timestamp":"2026-12-01T10:00:00Z","message":{"role":"user","parts":[{"text":"hi"}]}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, filepath.Join(dir, "linked.jsonl")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		diag := sources.NewDiagnostics()
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
		if err != nil || len(sessions) != 0 || diagCount(diag, "unsafe-qwen-artifact") < 1 {
			t.Fatalf("symlinked chat: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
		}
	})
}
