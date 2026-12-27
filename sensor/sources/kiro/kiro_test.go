package kiro

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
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
		AgentID: "kiro:default", ToolSlug: "kiro",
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

func setupKiroRoot(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	b := paths.Find("kiro.sessions")
	if b == nil || len(b.Candidates[paths.CurrentOS()]) == 0 {
		t.Fatal("kiro.sessions bundle missing")
	}
	root := paths.ExpandFor(b.Candidates[paths.CurrentOS()][0], paths.CurrentOS())
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

func writeJSON(t *testing.T, fp string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(fp), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fp, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestKiroSessions(t *testing.T) {
	root := setupKiroRoot(t)
	wsDir := filepath.Join(root, "ws1")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"sessionId": "kiro-1", "selectedModel": "claude",
		"history": []any{map[string]any{"message": map[string]any{"role": "user", "content": "hi"}}},
	}
	writeJSON(t, filepath.Join(wsDir, "kiro-1.json"), doc)
	if err := os.WriteFile(filepath.Join(wsDir, "sessions.json"), []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("kiro scan: %v %d", err, len(sessions))
	}
	validateV2(t, sessions)
}

func TestKiroExecutionSubagentsAndDiagnostics(t *testing.T) {
	root := setupKiroRoot(t)
	wsDir := filepath.Join(root, "ws1")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	createdMS := msTS("2026-12-01T10:00:00Z")
	index := []any{map[string]any{
		"sessionId": "kiro-1", "title": "title", "dateCreated": strconv.FormatInt(createdMS, 10), "workspaceDirectory": "/repo",
	}}
	writeJSON(t, filepath.Join(wsDir, "sessions.json"), index)

	secretA, secretB, secretC := sec('A'), sec('B'), sec('C')
	secretD, secretE, secretF := sec('D'), sec('E'), sec('F')
	secretG, secretH, secretI := sec('G'), sec('H'), sec('I')
	secretJ, secretK, secretL := sec('J'), sec('K'), sec('L')
	secretM, secretN := sec('M'), sec('N')

	sessionDoc := map[string]any{
		"sessionId": "kiro-1", "selectedModel": "claude-sonnet-4-5",
		"history": []any{
			map[string]any{
				"message": map[string]any{
					"role": "user", "id": "u1",
					"content": []any{
						map[string]any{"type": "text", "text": "prompt " + secretA},
						map[string]any{"type": "image", "source": map[string]any{"data": secretB}},
					},
				},
				"editorState": map[string]any{"text": "editor " + secretA},
			},
			map[string]any{
				"message":     map[string]any{"role": "assistant", "id": "a1", "content": "assistant answer " + secretC},
				"executionId": "exec-1",
				"promptLogs":  []any{map[string]any{"completion": "log " + secretD}},
			},
			map[string]any{
				"message": map[string]any{"role": "user", "id": "u2", "content": "second prompt " + secretN},
			},
			map[string]any{
				"message":     map[string]any{"role": "assistant", "id": "a2", "content": "done"},
				"executionId": "exec-2",
			},
		},
	}
	writeJSON(t, filepath.Join(wsDir, "kiro-1.json"), sessionDoc)
	if err := os.WriteFile(filepath.Join(wsDir, "bad.json"), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}

	exec1Start := msTS("2026-12-01T10:00:05Z")
	exec1End := msTS("2026-12-01T10:00:10Z")
	exec1 := map[string]any{
		"executionId": "exec-1", "chatSessionId": "kiro-1",
		"status": "succeed", "startTime": exec1Start, "endTime": exec1End,
		"actions": []any{
			map[string]any{
				"actionId": "act-1", "actionType": "runCommand", "actionState": "Success",
				"emittedAt": msTS("2026-12-01T10:00:05Z"), "endTime": msTS("2026-12-01T10:00:07Z"),
				"input":  map[string]any{"command": "rm -rf /tmp/kiro", "content": secretE},
				"output": map[string]any{"output": "out " + secretF, "exitCode": 7},
			},
			map[string]any{
				"actionId": "act-2", "actionType": "readFiles", "actionState": "Success",
				"emittedAt": msTS("2026-12-01T10:00:08Z"), "endTime": msTS("2026-12-01T10:00:09Z"),
				"input":  map[string]any{"files": []any{"/repo/a.go", "/repo/b.go"}, "content": secretG},
				"output": map[string]any{"content": "file " + secretH},
			},
			map[string]any{
				"actionId": "act-3", "actionType": "invokeSubAgent", "actionState": "Success",
				"emittedAt": msTS("2026-12-01T10:00:09Z"), "endTime": msTS("2026-12-01T10:00:10Z"),
				"input":  map[string]any{"agentName": "explorer", "prompt": "sub prompt " + secretI},
				"output": map[string]any{"subExecutionId": "sub-1", "response": "report " + secretJ},
			},
			map[string]any{
				"actionId": "act-4", "actionType": "runCommand", "actionState": "PendingAction",
				"subExecutionId": "sub-1", "emittedAt": msTS("2026-12-01T10:00:10Z"),
				"input": map[string]any{"command": "which uv"},
			},
			map[string]any{
				"actionId": "act-5", "actionType": "create", "actionState": "Success",
				"subExecutionId": "sub-1", "emittedAt": msTS("2026-12-01T10:00:11Z"), "endTime": msTS("2026-12-01T10:00:12Z"),
				"input":  map[string]any{"file": "/repo/sub.txt", "content": secretK},
				"output": map[string]any{"content": "wrote " + secretL},
			},
			map[string]any{
				"actionId": "act-6", "actionType": "say", "actionState": "Success",
				"output": map[string]any{"message": "say " + secretM},
			},
			map[string]any{
				"actionId": "act-7", "actionType": "model", "actionState": "Success",
			},
		},
	}
	exec2 := map[string]any{
		"executionId": "exec-2", "chatSessionId": "kiro-1",
		"status": "succeed", "startTime": msTS("2026-12-01T10:00:15Z"), "endTime": msTS("2026-12-01T10:00:16Z"),
		"actions": []any{},
	}
	agentRoot := filepath.Dir(root)
	execDir := filepath.Join(agentRoot, "profile1", "dir1")
	writeJSON(t, filepath.Join(execDir, "exec-hash-1"), exec1)
	writeJSON(t, filepath.Join(execDir, "exec-hash-2"), exec2)
	if err := os.WriteFile(filepath.Join(execDir, "bad-hash"), []byte(`{"actions":[bad`), 0o600); err != nil {
		t.Fatal(err)
	}

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 2 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if diagCount(diag, "malformed-session-json") != 1 || diagCount(diag, "malformed-kiro-execution") != 1 {
		t.Fatalf("diagnostics wrong: %+v", diag.List())
	}
	byID := map[string]contract.Session{}
	for _, s := range sessions {
		byID[s.ExternalSessionID] = s
	}
	rootSess, ok := byID["kiro-1"]
	if !ok || rootSess.StartedAt != "2026-12-01T10:00:00Z" || rootSess.EndedAt != "2026-12-01T10:00:16Z" {
		t.Fatalf("root bounds wrong: %+v", rootSess)
	}
	if len(rootSess.PromptSecrets) != 2 {
		t.Fatalf("root prompt secrets wrong: %+v", rootSess.PromptSecrets)
	}
	if len(rootSess.Turns) != 2 {
		t.Fatalf("root turns=%d want 2: %+v", len(rootSess.Turns), rootSess.Turns)
	}
	if rootSess.Turns[0].TurnID != "a1" || rootSess.Turns[0].ModelProvider != "anthropic" ||
		rootSess.Turns[0].ModelSlug != "claude-sonnet-4-5" ||
		rootSess.Turns[0].InputTokens != 0 || rootSess.Turns[0].OutputTokens != 0 ||
		rootSess.Turns[0].TS != "2026-12-01T10:00:10Z" ||
		rootSess.Turns[0].ToolCallCount == nil || *rootSess.Turns[0].ToolCallCount != 3 {
		t.Fatalf("root turn 0 wrong: %+v", rootSess.Turns[0])
	}
	if rootSess.Turns[1].TurnID != "a2" || rootSess.Turns[1].TS != "2026-12-01T10:00:16Z" ||
		rootSess.Turns[1].ToolCallCount != nil {
		t.Fatalf("root turn 1 wrong: %+v", rootSess.Turns[1])
	}
	if len(rootSess.Actions) != 6 {
		t.Fatalf("root actions=%d want 6: %+v", len(rootSess.Actions), rootSess.Actions)
	}
	byCall := map[string][]contract.ActionEvent{}
	for _, a := range rootSess.Actions {
		byCall[a.ToolCallID] = append(byCall[a.ToolCallID], a)
	}
	run := byCall["act-1"]
	if len(run) != 2 || run[0].ToolName != "runCommand" || run[0].Kind != "bash" ||
		run[0].ToolClass != "destructive" || run[0].Input != "rm -rf /tmp/kiro" ||
		run[0].EventType != "command.exec" ||
		run[1].EventType != "command.result" || run[1].ExitCode == nil || *run[1].ExitCode != 7 ||
		run[1].DurationMS == nil || *run[1].DurationMS != 2000 || run[1].TS != "2026-12-01T10:00:07Z" {
		t.Fatalf("runCommand call/result wrong: %+v", run)
	}
	read := byCall["act-2"]
	if len(read) != 2 || read[0].ToolName != "readFiles" || read[0].Kind != "read" ||
		read[0].Input != "/repo/a.go /repo/b.go" || read[1].EventType != "tool.result" ||
		read[1].ExitCode != nil || read[1].DurationMS == nil || *read[1].DurationMS != 1000 {
		t.Fatalf("readFiles call/result wrong: %+v", read)
	}
	invoke := byCall["act-3"]
	if len(invoke) != 2 || invoke[0].ToolName != "invokeSubAgent" || invoke[0].Kind != "agent" ||
		invoke[0].Input != "explorer" || invoke[1].EventType != "tool.result" ||
		invoke[1].ExitCode != nil || invoke[1].DurationMS == nil || *invoke[1].DurationMS != 1000 {
		t.Fatalf("invokeSubAgent call/result wrong: %+v", invoke)
	}

	child, ok := byID["kiro-1:sub-1"]
	if !ok || child.ParentSessionID != sources.SessionID("kiro", "kiro-1") ||
		child.SubAgentID != "sub-1" || child.StartedAt != "2026-12-01T10:00:10Z" ||
		child.EndedAt != "2026-12-01T10:00:12Z" || len(child.PromptSecrets) != 0 {
		t.Fatalf("child lineage/bounds wrong: %+v", child)
	}
	if len(child.Turns) != 1 || child.Turns[0].TurnID != "session_rollup" ||
		child.Turns[0].ToolCallCount == nil || *child.Turns[0].ToolCallCount != 2 {
		t.Fatalf("child turns wrong: %+v", child.Turns)
	}
	if len(child.Actions) != 3 {
		t.Fatalf("child actions=%d want 3: %+v", len(child.Actions), child.Actions)
	}
	childByCall := map[string][]contract.ActionEvent{}
	for _, a := range child.Actions {
		if a.SubAgentID != "sub-1" {
			t.Fatalf("child action missing SubAgentID: %+v", a)
		}
		childByCall[a.ToolCallID] = append(childByCall[a.ToolCallID], a)
	}
	pending := childByCall["act-4"]
	if len(pending) != 1 || pending[0].Input != "which uv" || pending[0].EventType != "command.exec" {
		t.Fatalf("pending runCommand wrong: %+v", pending)
	}
	create := childByCall["act-5"]
	if len(create) != 2 || create[0].ToolName != "create" || create[0].Kind != "write" ||
		create[0].Input != "/repo/sub.txt" || create[1].EventType != "tool.result" ||
		create[1].ExitCode != nil || create[1].DurationMS == nil || *create[1].DurationMS != 1000 {
		t.Fatalf("child create call/result wrong: %+v", create)
	}

	blob, _ := json.Marshal(sessions)
	for _, bad := range []string{
		secretA, secretB, secretC, secretD, secretE, secretF, secretG,
		secretH, secretI, secretJ, secretK, secretL, secretM, secretN,
	} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("raw secret leaked: %s", bad[:8])
		}
	}
	for _, content := range []string{
		"prompt ", "assistant answer", "log ", "out ", "file ", "report ",
		"sub prompt", "say ", "second prompt", "wrote ",
	} {
		if strings.Contains(string(blob), content) {
			t.Fatalf("raw content leaked: %q", content)
		}
	}
	validateV2(t, sessions)

	filtered, err := Adapter{}.Scan(sources.ScanOpts{
		Attribution: attr(), SinceMillis: msTS("2026-12-01T10:01:00Z"),
	})
	if err != nil || len(filtered) != 0 {
		t.Fatalf("since filter wrong: %v %d", err, len(filtered))
	}
}

func TestKiroSymlinkRefusal(t *testing.T) {
	root := setupKiroRoot(t)
	wsDir := filepath.Join(root, "ws1")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(t.TempDir(), "real.json")
	if err := os.WriteFile(real, []byte(`{"sessionId":"kiro-link","selectedModel":"claude","history":[{"message":{"role":"user","content":"hi"}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(wsDir, "kiro-link.json")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 0 || diagCount(diag, "unsafe-kiro-artifact") < 1 {
		t.Fatalf("symlinked session: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
}
