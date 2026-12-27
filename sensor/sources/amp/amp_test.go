package amp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "amp:default", ToolSlug: "amp",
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

func msTS(iso string) int64 {
	tm, err := time.Parse(time.RFC3339, iso)
	if err != nil {
		panic(err)
	}
	return tm.UnixMilli()
}

func setupAmpRoot(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("AMP_THREADS_DIR", "")
	t.Setenv("XDG_DATA_HOME", "")
	b := paths.Find("amp.threads")
	if b == nil || len(b.Candidates[paths.CurrentOS()]) == 0 {
		t.Fatal("amp.threads bundle missing")
	}
	dir := paths.ExpandFor(b.Candidates[paths.CurrentOS()][0], paths.CurrentOS())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeThread(t *testing.T, dir, name string, doc any) {
	t.Helper()
	var data []byte
	switch v := doc.(type) {
	case string:
		data = []byte(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		data = b
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAmpThreads(t *testing.T) {
	dir := setupAmpRoot(t)
	doc := `{"id":"T-abc","created":1796000000000,"messages":[
		{"role":"user","content":"hi"},
		{"role":"assistant","content":"hello","usage":{"inputTokens":5,"outputTokens":7}}
	]}`
	if err := os.WriteFile(filepath.Join(dir, "T-abc.json"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 || sessions[0].Turns[0].OutputTokens != 7 {
		t.Fatalf("amp parse: %v %+v", err, sessions)
	}
	validateV2(t, sessions)
}

func TestThreadForensicsToolsPromptLineage(t *testing.T) {
	dir := setupAmpRoot(t)

	titleSecret := sec('A')
	prompt1Secret := sec('B')
	thinkingSecret := sec('C')
	assistantSecret := sec('D')
	rawArgSecret := sec('E')
	outputSecret := sec('F')
	editOldSecret := sec('G')
	editNewSecret := sec('H')
	diffSecret := sec('I')
	imageSecret := sec('J')
	prompt2Secret := sec('K')
	childPromptSecret := sec('L')

	root := map[string]any{
		"v": 12, "id": "T-root", "created": msTS("2026-12-01T10:00:00Z"),
		"title": "title " + titleSecret, "agentMode": "smart",
		"env": map[string]any{
			"initial": map[string]any{
				"trees": []any{
					map[string]any{
						"uri": "file:///repo",
						"repository": map[string]any{
							"ref": "refs/heads/feature/amp", "type": "git",
						},
					},
				},
			},
		},
		"usageLedger": map[string]any{
			"events": []any{
				map[string]any{
					"id": "ledger-1", "timestamp": "2026-12-01T10:00:20Z",
					"model": "claude-ledger", "tokens": map[string]any{"input": 999, "output": 999},
				},
			},
		},
		"messages": []any{
			map[string]any{
				"role": "user", "messageId": 0,
				"meta": map[string]any{"sentAt": msTS("2026-12-01T10:00:00Z")},
				"content": []any{
					map[string]any{"type": "text", "text": "prompt one " + prompt1Secret},
					map[string]any{"type": "image", "source": map[string]any{"mediaType": "image/png", "data": imageSecret}},
				},
			},
			map[string]any{
				"role": "assistant", "messageId": 1,
				"content": []any{
					map[string]any{"type": "thinking", "thinking": "thinking " + thinkingSecret},
					map[string]any{"type": "text", "text": "assistant text " + assistantSecret},
					map[string]any{
						"type": "tool_use", "id": "toolu_01", "name": "shell_command", "complete": true,
						"input": map[string]any{
							"command": "rm -rf /tmp/amp", "workdir": "/repo", "content": rawArgSecret,
						},
					},
					map[string]any{
						"type": "tool_use", "id": "toolu_02", "name": "edit_file", "complete": true,
						"input": map[string]any{
							"path": "src/main.go", "old_string": "old " + editOldSecret,
							"new_string": "new " + editNewSecret,
						},
					},
					map[string]any{
						"type": "tool_use", "id": "toolu_03", "name": "Bash", "complete": true,
						"input": map[string]any{"cmd": "sleep 99", "run_in_background": true, "content": rawArgSecret},
					},
				},
				"state": map[string]any{"type": "complete", "stopReason": "tool_use"},
				"usage": map[string]any{
					"model": "claude-opus-4-5-20251101", "inputTokens": 100, "outputTokens": 50,
					"cacheCreationInputTokens": 10, "cacheReadInputTokens": 20, "totalInputTokens": 130,
					"timestamp": "2026-12-01T10:00:05Z", "credits": 1.5,
				},
			},
			map[string]any{
				"role": "user", "messageId": 2,
				"meta": map[string]any{"sentAt": msTS("2026-12-01T10:00:08Z")},
				"content": []any{
					map[string]any{
						"type": "tool_result", "toolUseID": "toolu_01",
						"run": map[string]any{
							"status": "done",
							"result": map[string]any{"output": "output " + outputSecret, "exitCode": 7},
						},
					},
					map[string]any{
						"type": "tool_result", "toolUseID": "toolu_02",
						"run": map[string]any{
							"status": "done",
							"result": map[string]any{"diff": "diff " + diffSecret},
						},
					},
					map[string]any{
						"type": "tool_result", "toolUseID": "toolu_03",
						"run": map[string]any{
							"status": "done",
							"result": map[string]any{"output": "Command running in background"},
						},
					},
				},
			},
			map[string]any{
				"role": "user", "messageId": 3,
				"meta":    map[string]any{"sentAt": msTS("2026-12-01T10:00:09Z")},
				"content": []any{map[string]any{"type": "text", "text": "second prompt " + prompt2Secret}},
			},
			map[string]any{
				"role": "assistant", "messageId": 4,
				"content": []any{map[string]any{"type": "text", "text": "final answer"}},
				"usage": map[string]any{
					"model": "gpt-5.2", "inputTokens": 40, "outputTokens": 10,
					"timestamp": "2026-12-01T10:00:10Z",
				},
			},
		},
	}
	writeThread(t, dir, "T-root.json", root)

	child := map[string]any{
		"v": 3, "id": "T-child", "created": msTS("2026-12-01T10:01:00Z"),
		"relationships": []any{map[string]any{
			"threadID": "T-root", "type": "fork", "role": "child",
		}},
		"messages": []any{
			map[string]any{
				"role": "user", "messageId": 0,
				"meta": map[string]any{"sentAt": msTS("2026-12-01T10:01:00Z")},
				"content": []any{
					map[string]any{"type": "text", "text": "child prompt " + childPromptSecret},
				},
			},
			map[string]any{
				"role": "assistant", "messageId": 1,
				"content": []any{
					map[string]any{
						"type": "tool_use", "id": "child-tool", "name": "read_file",
						"input": map[string]any{"path": "/repo/child.txt"},
					},
				},
				"usage": map[string]any{
					"model": "claude-sonnet-4-5", "inputTokens": 10, "outputTokens": 5,
					"timestamp": "2026-12-01T10:01:02Z",
				},
			},
		},
	}
	writeThread(t, dir, "T-child.json", child)

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 2 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	if !(Adapter{}).Discover() {
		t.Fatal("Discover must report threads dir")
	}
	byID := map[string]contract.Session{}
	for _, s := range sessions {
		byID[s.ExternalSessionID] = s
	}
	rootSess, ok := byID["T-root"]
	if !ok || rootSess.StartedAt != msToRFC3339(msTS("2026-12-01T10:00:00Z")) ||
		rootSess.EndedAt != msToRFC3339(msTS("2026-12-01T10:00:10Z")) ||
		rootSess.GitBranch != "feature/amp" || rootSess.ParentSessionID != "" || rootSess.SubAgentID != "" {
		t.Fatalf("root metadata wrong: %+v", rootSess)
	}
	if len(rootSess.Turns) != 2 || len(rootSess.Actions) != 6 {
		t.Fatalf("root turns/actions wrong: turns=%+v actions=%+v", rootSess.Turns, rootSess.Actions)
	}
	t0, t1 := rootSess.Turns[0], rootSess.Turns[1]
	if t0.TurnID != "T-root:1" || t0.ModelProvider != "anthropic" ||
		t0.ModelSlug != "claude-opus-4-5-20251101" || t0.InputTokens != 100 ||
		t0.OutputTokens != 50 || t0.CacheReadTokens != 20 || t0.CacheWriteTokens != 10 ||
		t0.ToolCallCount == nil || *t0.ToolCallCount != 3 ||
		t0.TS != msToRFC3339(msTS("2026-12-01T10:00:05Z")) {
		t.Fatalf("root turn 0 wrong: %+v", t0)
	}
	if t1.TurnID != "T-root:4" || t1.ModelProvider != "openai" || t1.ModelSlug != "gpt-5.2" ||
		t1.InputTokens != 40 || t1.OutputTokens != 10 || t1.CacheReadTokens != 0 ||
		t1.CacheWriteTokens != 0 || t1.ToolCallCount != nil {
		t.Fatalf("root turn 1 wrong: %+v", t1)
	}
	if len(rootSess.PromptSecrets) != 2 {
		t.Fatalf("root prompt secrets wrong: %+v", rootSess.PromptSecrets)
	}
	byCall := map[string][]contract.ActionEvent{}
	for _, a := range rootSess.Actions {
		byCall[a.ToolCallID] = append(byCall[a.ToolCallID], a)
	}
	shell := byCall["toolu_01"]
	if len(shell) != 2 || shell[0].ToolName != "shell_command" || shell[0].Kind != "bash" ||
		shell[0].ToolClass != "destructive" || shell[0].Input != "rm -rf /tmp/amp" ||
		shell[0].EventType != "command.exec" || shell[0].TS != msToRFC3339(msTS("2026-12-01T10:00:05Z")) ||
		shell[1].EventType != "command.result" || shell[1].ExitCode == nil || *shell[1].ExitCode != 7 ||
		shell[1].DurationMS == nil || *shell[1].DurationMS != 3000 {
		t.Fatalf("shell call/result wrong: %+v", shell)
	}
	edit := byCall["toolu_02"]
	if len(edit) != 2 || edit[0].ToolName != "edit_file" || edit[0].Kind != "edit" ||
		edit[0].ToolClass != "write" || edit[0].Input != "src/main.go" ||
		edit[0].EventType != "file.write" || edit[1].EventType != "tool.result" ||
		edit[1].ExitCode != nil || edit[1].DurationMS == nil || *edit[1].DurationMS != 3000 {
		t.Fatalf("edit call/result wrong: %+v", edit)
	}
	background := byCall["toolu_03"]
	if len(background) != 2 || background[0].Input != "sleep 99" || background[0].ToolName != "Bash" ||
		background[1].ExitCode != nil || background[1].DurationMS == nil || *background[1].DurationMS != 3000 {
		t.Fatalf("background call/result wrong: %+v", background)
	}

	childSess, ok := byID["T-child"]
	if !ok || childSess.ParentSessionID != sources.SessionID("amp", "T-root") ||
		childSess.SubAgentID != "T-child" || len(childSess.PromptSecrets) != 0 {
		t.Fatalf("child lineage/prompt gating wrong: %+v", childSess)
	}
	if len(childSess.Turns) != 1 || childSess.Turns[0].InputTokens != 10 ||
		childSess.Turns[0].OutputTokens != 5 || len(childSess.Actions) != 1 ||
		childSess.Actions[0].SubAgentID != "T-child" ||
		childSess.Actions[0].Input != "/repo/child.txt" || childSess.Actions[0].Kind != "read" {
		t.Fatalf("child turns/actions wrong: %+v", childSess)
	}

	blob, _ := json.Marshal(sessions)
	for _, bad := range []string{
		titleSecret, prompt1Secret, thinkingSecret, assistantSecret, rawArgSecret,
		outputSecret, editOldSecret, editNewSecret, diffSecret, imageSecret,
		prompt2Secret, childPromptSecret,
	} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("raw secret leaked: %s", bad[:8])
		}
	}
	for _, content := range []string{
		"title ", "prompt one", "thinking ", "assistant text", "output ", "old ",
		"new ", "diff ", "second prompt", "final answer", "child prompt", "Command running in background",
	} {
		if strings.Contains(string(blob), content) {
			t.Fatalf("raw content leaked: %q", content)
		}
	}
	validateV2(t, sessions)

	filtered, err := Adapter{}.Scan(sources.ScanOpts{
		Attribution: attr(), SinceMillis: msTS("2026-12-01T10:02:00Z"),
	})
	if err != nil || len(filtered) != 0 {
		t.Fatalf("since filter wrong: %v %d", err, len(filtered))
	}
}

func TestUsageLedgerFallback(t *testing.T) {
	dir := setupAmpRoot(t)
	doc := map[string]any{
		"v": 4, "id": "T-ledger", "created": msTS("2026-12-01T10:00:00Z"),
		"usageLedger": map[string]any{"events": []any{
			map[string]any{
				"id": "e1", "timestamp": "2026-12-01T10:00:05Z", "model": "gpt-5",
				"tokens": map[string]any{"input": 30, "output": 5}, "toMessageId": 1,
			},
			map[string]any{
				"id": "e2", "timestamp": "2026-12-01T10:00:06Z", "model": "gpt-5",
				"tokens": map[string]any{"input": 0, "output": 0},
			},
		}},
		"messages": []any{
			map[string]any{
				"role": "user", "messageId": 0,
				"content": []any{map[string]any{"type": "text", "text": "ledger prompt"}},
			},
			map[string]any{
				"role": "assistant", "messageId": 1,
				"content": []any{
					map[string]any{
						"type": "tool_use", "id": "led-tool", "name": "shell_command",
						"input": map[string]any{"command": "echo hi"},
					},
				},
			},
		},
	}
	writeThread(t, dir, "T-ledger.json", doc)
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("ledger scan: %v sessions=%d", err, len(sessions))
	}
	s := sessions[0]
	if len(s.Turns) != 1 || s.Turns[0].ModelProvider != "openai" || s.Turns[0].ModelSlug != "gpt-5" ||
		s.Turns[0].InputTokens != 30 || s.Turns[0].OutputTokens != 5 ||
		s.Turns[0].TS != msToRFC3339(msTS("2026-12-01T10:00:05Z")) {
		t.Fatalf("ledger turns wrong: %+v", s.Turns)
	}
	if len(s.Actions) != 1 || s.Actions[0].ToolName != "shell_command" ||
		s.Actions[0].Input != "echo hi" || s.Actions[0].Kind != "bash" {
		t.Fatalf("ledger actions wrong: %+v", s.Actions)
	}
	validateV2(t, sessions)
}

func TestAmpEnvRootsDiagnosticsAndSymlinks(t *testing.T) {
	t.Run("env override and XDG", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)

		custom := filepath.Join(t.TempDir(), "threads")
		if err := os.MkdirAll(custom, 0o755); err != nil {
			t.Fatal(err)
		}
		writeThread(t, custom, "T-env.json", `{"id":"T-env","created":1796000000000,"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"ok","usage":{"inputTokens":2,"outputTokens":3}}]}`)
		t.Setenv("AMP_THREADS_DIR", custom)
		t.Setenv("XDG_DATA_HOME", "")
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
		if err != nil || len(sessions) != 1 || sessions[0].ExternalSessionID != "T-env" {
			t.Fatalf("AMP_THREADS_DIR override failed: %v %+v", err, sessions)
		}

		if paths.CurrentOS() == paths.Win32 {
			return
		}
		xdg := t.TempDir()
		t.Setenv("AMP_THREADS_DIR", "")
		t.Setenv("XDG_DATA_HOME", xdg)
		xdgThreads := filepath.Join(xdg, "amp", "threads")
		if err := os.MkdirAll(xdgThreads, 0o755); err != nil {
			t.Fatal(err)
		}
		writeThread(t, xdgThreads, "T-xdg.json", `{"id":"T-xdg","created":1796000000000,"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"ok","usage":{"inputTokens":1,"outputTokens":2}}]}`)
		sessions, err = Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
		if err != nil || len(sessions) != 1 || sessions[0].ExternalSessionID != "T-xdg" {
			t.Fatalf("XDG_DATA_HOME override failed: %v %+v", err, sessions)
		}
	})

	t.Run("malformed and symlink files", func(t *testing.T) {
		dir := setupAmpRoot(t)
		if err := os.WriteFile(filepath.Join(dir, "T-bad.json"), []byte("{bad"), 0o600); err != nil {
			t.Fatal(err)
		}
		writeThread(t, dir, "T-good.json", `{"id":"T-good","created":1796000000000,"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"ok","usage":{"inputTokens":1,"outputTokens":2}}]}`)
		real := filepath.Join(t.TempDir(), "real.json")
		if err := os.WriteFile(real, []byte(`{"id":"T-link","created":1796000000000}`), 0o600); err != nil {
			t.Fatal(err)
		}
		symlinked := os.Symlink(real, filepath.Join(dir, "T-link.json")) == nil
		diag := sources.NewDiagnostics()
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
		if err != nil || len(sessions) != 1 || sessions[0].ExternalSessionID != "T-good" {
			t.Fatalf("malformed/symlink scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
		}
		if diagCount(diag, "malformed-amp-thread") != 1 {
			t.Fatalf("malformed diagnostic wrong: %+v", diag.List())
		}
		if symlinked && diagCount(diag, "unsafe-amp-artifact") != 1 {
			t.Fatalf("symlink diagnostic wrong: %+v", diag.List())
		}
		blob, _ := json.Marshal(diag.List())
		if strings.Contains(string(blob), "T-bad") || strings.Contains(string(blob), "T-link") {
			t.Fatalf("diagnostics leaked paths: %s", blob)
		}
	})

	t.Run("symlink root refused", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("AMP_THREADS_DIR", "")
		t.Setenv("XDG_DATA_HOME", "")
		b := paths.Find("amp.threads")
		root := paths.ExpandFor(b.Candidates[paths.CurrentOS()][0], paths.CurrentOS())
		if err := os.MkdirAll(filepath.Dir(root), 0o755); err != nil {
			t.Fatal(err)
		}
		real := filepath.Join(t.TempDir(), "real")
		if err := os.MkdirAll(real, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, root); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if (Adapter{}).Discover() {
			t.Fatal("symlinked root must not report discovered")
		}
		diag := sources.NewDiagnostics()
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
		if err != nil || len(sessions) != 0 || diagCount(diag, "unsafe-amp-artifact") < 1 {
			t.Fatalf("symlink root: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
		}
	})
}
