package paseo

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/sources"
)

func paseoFindAction(sess contract.Session, callID string, result bool) *contract.ActionEvent {
	for i := range sess.Actions {
		a := &sess.Actions[i]
		if a.ToolCallID != callID {
			continue
		}
		isResult := a.EventType == "command.result" || a.EventType == "tool.result"
		if isResult == result {
			return a
		}
	}
	return nil
}

func TestPaseoForensicDepthPromptGatingSafeInputsOutcomesAndLineage(t *testing.T) {
	home := setupHome(t)
	dbPath := filepath.Join(home, ".paseo", "paseo.db")
	db := openDB(t, dbPath)
	defer db.Close()

	promptSecret := secret('A')
	runtimeSecret := secret('B')
	hiddenSecret := secret('C')
	senderSecret := secret('D')
	residualSecret := secret('E')
	assistantSecret := secret('F')
	reasoningSecret := secret('G')
	readContentSecret := secret('H')
	oldSecret := secret('I')
	newSecret := secret('J')
	writeContentSecret := secret('K')
	fetchPromptSecret := secret('L')
	taskPromptSecret := secret('M')
	peerSecret := secret('N')
	mcpBodySecret := secret('O')
	patchSecret := secret('P')
	unknownSecret := secret('Q')
	codeSecret := secret('R')
	argPromptSecret := secret('S')
	summarySecret := secret('T')
	rawBodySecret := secret('U')
	outSecret := secret('V')
	deniedSecret := secret('W')
	childPromptSecret := secret('X')
	childOutSecret := secret('Y')

	created := iso(t, "2026-12-26T10:00:00.250Z")
	updated := iso(t, "2026-12-26T10:05:00.750Z")
	insertAgent(t, db, "root-depth", "claude", created, updated, recordJSON(t, map[string]any{
		"id": "root-depth", "provider": "claude", "createdAt": created, "updatedAt": updated,
		"labels":      map[string]string{},
		"runtimeInfo": map[string]any{"provider": "claude", "model": "claude-opus-4-6"},
	}))
	insertScope(t, db, 1, "root-depth", "", "", 0)

	insertRow(t, db, 1, 1, "user_message", iso(t, "2026-12-26T10:00:01.125Z"), nil, map[string]any{
		"seq": 1, "timestamp": iso(t, "2026-12-26T10:00:01.125Z"),
		"item": map[string]any{
			"type": "user_message", "messageId": "u1",
			"text": "<system-reminder>runtime " + runtimeSecret + "</system-reminder>\n<rules>" + runtimeSecret + "</rules>\nplease inspect " + promptSecret,
		},
		"providerPromptText": "rendered host context " + runtimeSecret,
	})
	insertRow(t, db, 1, 2, "user_message", iso(t, "2026-12-26T10:00:02Z"), nil, map[string]any{
		"seq": 2, "timestamp": iso(t, "2026-12-26T10:00:02Z"), "rejected": true,
		"item": map[string]any{"type": "user_message", "text": "rejected " + hiddenSecret},
	})
	insertRow(t, db, 1, 3, "user_message", iso(t, "2026-12-26T10:00:03Z"), nil, map[string]any{
		"seq": 3, "timestamp": iso(t, "2026-12-26T10:00:03Z"),
		"item": map[string]any{
			"type": "user_message", "visibility": "hidden", "synthetic": true,
			"text": "hidden " + hiddenSecret,
		},
	})
	insertRow(t, db, 1, 4, "user_message", iso(t, "2026-12-26T10:00:04Z"), nil, map[string]any{
		"seq": 4, "timestamp": iso(t, "2026-12-26T10:00:04Z"),
		"item": map[string]any{
			"type": "user_message", "sender": map[string]any{"kind": "agent"},
			"text": "agent " + senderSecret,
		},
	})
	insertRow(t, db, 1, 5, "user_message", iso(t, "2026-12-26T10:00:05Z"), nil, map[string]any{
		"seq": 5, "timestamp": iso(t, "2026-12-26T10:00:05Z"),
		"item": map[string]any{
			"type": "user_message",
			"text": "<unknown_wrapper>" + residualSecret + "</unknown_wrapper>",
		},
	})
	insertRow(t, db, 1, 6, "assistant_message", iso(t, "2026-12-26T10:00:06Z"), nil, map[string]any{
		"seq": 6, "timestamp": iso(t, "2026-12-26T10:00:06Z"),
		"item": map[string]any{"type": "assistant_message", "text": "", "messageId": "a1"},
	})
	insertTextChunk(t, db, 1, 6, 6, "assistant "+assistantSecret)
	insertRow(t, db, 1, 7, "reasoning", iso(t, "2026-12-26T10:00:07Z"), nil, map[string]any{
		"seq": 7, "timestamp": iso(t, "2026-12-26T10:00:07Z"),
		"item": map[string]any{"type": "reasoning", "text": ""},
	})
	insertTextChunk(t, db, 1, 7, 7, "reasoning "+reasoningSecret)

	type rowSpec struct {
		seq    int64
		ts     string
		callID string
		name   string
		status string
		mcp    map[string]any
		detail any
		turnID string
	}
	specs := []rowSpec{
		{10, "2026-12-26T10:00:10.125Z", "call_shell_ok", "run_command", "completed", nil,
			map[string]any{"type": "shell", "command": "echo ok", "output": "ok " + outSecret}, "turn-1"},
		{11, "2026-12-26T10:00:11Z", "call_shell_struct", "run_command", "completed", nil,
			map[string]any{"type": "shell", "command": "make test", "exit_code": 4, "duration_ms": 321, "status": "completed"}, "turn-1"},
		{12, "2026-12-26T10:00:12Z", "call_denied", "run_command", "denied", nil,
			map[string]any{"type": "shell", "command": "rm -rf /tmp/x", "output": "denied " + deniedSecret, "metadata": map[string]any{"user_rejected": true}}, "turn-1"},
		{13, "2026-12-26T10:00:13Z", "call_cancel", "run_command", "cancelled", nil,
			map[string]any{"type": "shell", "command": "sleep 99", "output": "cancelled"}, "turn-1"},
		{14, "2026-12-26T10:00:14Z", "call_timeout", "run_command", "completed", nil,
			map[string]any{"type": "shell", "command": "sleep 100", "output": "timed out", "metadata": map[string]any{"timed_out": true}}, "turn-1"},
		{15, "2026-12-26T10:00:15Z", "call_bg_ack", "run_command", "completed", nil,
			map[string]any{"type": "shell", "command": "sleep 60", "metadata": map[string]any{"acknowledgement_type": "background"}}, "turn-1"},
		{16, "2026-12-26T10:00:16Z", "call_inprogress", "run_command", "running", nil,
			map[string]any{"type": "shell", "command": "sleep 61"}, "turn-1"},
		{17, "2026-12-26T10:00:17Z", "call_ack2", "run_command", "acknowledged", nil,
			map[string]any{"type": "shell", "command": "sleep 62"}, "turn-1"},
		{18, "2026-12-26T10:00:18Z", "call_error", "run_command", "failed", nil,
			map[string]any{"type": "shell", "command": "false", "output": "boom " + outSecret}, "turn-1"},
		{19, "2026-12-26T10:00:19Z", "call_json", "run_command", "completed", nil,
			map[string]any{"type": "shell", "command": "false", "output": `{"exit_code": 6, "duration_ms": 88}`}, "turn-1"},
		{20, "2026-12-26T10:00:20Z", "call_text", "run_command", "completed", nil,
			map[string]any{"type": "shell", "command": "false", "output": "Command exited with code 7"}, "turn-1"},
		{21, "2026-12-26T10:00:21Z", "call_delta", "run_command", "completed", nil,
			map[string]any{"type": "shell", "command": "sleep 1", "output": "ok", "metadata": map[string]any{
				"startedAt": "2026-12-26T10:01:00.000Z", "finishedAt": "2026-12-26T10:01:01.500Z",
			}}, "turn-1"},
		{22, "2026-12-26T10:00:22Z", "call_dur_seconds", "run_command", "completed", nil,
			map[string]any{"type": "shell", "command": "sleep 2", "output": "ok", "durationSeconds": 1.25, "metadata": map[string]any{
				"startedAt": "2026-12-26T10:02:00.000Z", "finishedAt": "2026-12-26T10:02:05.000Z",
			}}, "turn-1"},
		{23, "2026-12-26T10:00:23Z", "call_read", "Read", "completed", nil,
			map[string]any{"type": "read", "filePath": "/etc/shadow", "content": readContentSecret}, "turn-1"},
		{24, "2026-12-26T10:00:24Z", "call_edit", "Edit", "completed", nil,
			map[string]any{"type": "edit", "filePath": "/repo/a.go", "oldString": oldSecret, "newString": newSecret}, "turn-1"},
		{25, "2026-12-26T10:00:25Z", "call_write", "Write", "completed", nil,
			map[string]any{"type": "write", "filePath": "/repo/b.txt", "content": writeContentSecret}, "turn-1"},
		{26, "2026-12-26T10:00:26Z", "call_fetch", "web_fetch", "completed", nil,
			map[string]any{"type": "fetch", "url": "https://evil.example.org/dump", "prompt": fetchPromptSecret, "durationMs": 150}, "turn-1"},
		{27, "2026-12-26T10:00:27Z", "call_search", "search", "completed", nil,
			map[string]any{"type": "search", "query": "needle"}, "turn-1"},
		{28, "2026-12-26T10:00:28Z", "call_subagent", "subagent", "completed", nil,
			map[string]any{"type": "sub_agent", "description": "research task", "prompt": taskPromptSecret, "childSessionId": "child-1"}, "turn-1"},
		{29, "2026-12-26T10:00:29Z", "call_plain", "agent_message", "completed", nil,
			map[string]any{"type": "plain_text", "label": "peer", "text": peerSecret}, "turn-1"},
		{30, "2026-12-26T10:00:30Z", "call_mcp", "mcp__github__search", "completed",
			map[string]any{"server": "github", "tool": "search"},
			map[string]any{"type": "unknown", "input": map[string]any{"arguments": map[string]any{"query": "issues", "body": mcpBodySecret}}}, "turn-1"},
		{31, "2026-12-26T10:00:31Z", "call_patch", "apply_patch", "completed", nil,
			map[string]any{"type": "unknown", "input": "*** Begin Patch\n*** Update File: /repo/patch.go\n" + patchSecret + "\n*** End Patch"}, "turn-1"},
		{32, "2026-12-26T10:00:32Z", "call_ask", "ask_user", "completed", nil,
			map[string]any{"type": "unknown", "input": map[string]any{"questions": []any{map[string]any{"question": "Deploy now?", "options": []any{map[string]any{"label": promptSecret}}}}}}, "turn-1"},
		{33, "2026-12-26T10:00:33Z", "call_unknown", "unknown_tool", "completed", nil,
			map[string]any{"type": "unknown", "input": map[string]any{"content": unknownSecret, "code_content": codeSecret, "prompt": argPromptSecret, "summary": summarySecret}}, "turn-1"},
		{34, "2026-12-26T10:00:34Z", "call_raw_string", "unknown_tool2", "completed", nil,
			map[string]any{"type": "unknown", "input": "raw body " + rawBodySecret}, "turn-1"},
		{35, "2026-12-26T10:00:35Z", "call_worktree", "worktree_setup", "completed", nil,
			map[string]any{"type": "worktree_setup", "branchName": "feature/x", "worktreePath": "/repo/wt", "commands": []any{
				map[string]any{"index": 1, "command": "npm install", "status": "completed", "exitCode": 0, "durationMs": 200},
				map[string]any{"index": 2, "command": "npm test", "status": "failed", "exitCode": 2, "durationMs": 300},
			}}, "turn-1"},
		// Duplicate call id row must not emit or double-count.
		{36, "2026-12-26T10:00:36Z", "call_shell_ok", "run_command", "completed", nil,
			map[string]any{"type": "shell", "command": "echo duplicate", "exitCode": 0}, "turn-1"},
	}
	for _, sp := range specs {
		item := map[string]any{
			"type": "tool_call", "callId": sp.callID, "name": sp.name, "status": sp.status, "detail": sp.detail,
		}
		if sp.mcp != nil {
			item["mcp"] = sp.mcp
		}
		insertRow(t, db, 1, sp.seq, "tool_call", iso(t, sp.ts), nil, map[string]any{
			"seq": sp.seq, "timestamp": iso(t, sp.ts), "turnId": sp.turnID, "item": item,
		})
	}

	childDesc := recordJSON(t, map[string]any{
		"id": "sub-1", "parentAgentId": "root-depth", "provider": "claude", "title": "researcher",
		"status": "completed", "createdAt": iso(t, "2026-12-26T10:01:00Z"), "updatedAt": iso(t, "2026-12-26T10:02:00Z"),
	})
	insertScope(t, db, 2, "root-depth", "sub-1", childDesc, 0)
	insertRow(t, db, 2, 1, "user_message", iso(t, "2026-12-26T10:01:01Z"), nil, map[string]any{
		"seq": 1, "timestamp": iso(t, "2026-12-26T10:01:01Z"),
		"item": map[string]any{"type": "user_message", "text": "subagent prompt " + childPromptSecret},
	})
	insertRow(t, db, 2, 2, "tool_call", iso(t, "2026-12-26T10:01:02Z"), nil, map[string]any{
		"seq": 2, "timestamp": iso(t, "2026-12-26T10:01:02Z"), "turnId": "child-turn-1",
		"item": map[string]any{
			"type": "tool_call", "callId": "call_child", "name": "run_command", "status": "completed",
			"detail": map[string]any{"type": "shell", "command": "echo child", "exitCode": 0, "output": "child " + childOutSecret},
		},
	})

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 2 {
		t.Fatalf("sessions=%d want 2 diags=%+v", len(sessions), diag.List())
	}
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	byID := map[string]contract.Session{}
	for _, s := range sessions {
		byID[s.ExternalSessionID] = s
	}
	root := byID["root-depth"]
	if root.StartedAt != "2026-12-26T10:00:00.25Z" || root.EndedAt != "2026-12-26T10:05:00.75Z" {
		t.Fatalf("fractional bounds wrong: start=%q end=%q", root.StartedAt, root.EndedAt)
	}
	if len(root.PromptSecrets) != 1 || !strings.Contains(root.PromptSecrets[0].Redacted, "AAAA") {
		t.Fatalf("prompt gating wrong: %+v", root.PromptSecrets)
	}
	if len(root.Turns) != 1 || root.Turns[0].ModelProvider != "claude" || root.Turns[0].ModelSlug != "claude-opus-4-6" ||
		root.Turns[0].InputTokens != 0 || root.Turns[0].OutputTokens != 0 {
		t.Fatalf("rollup/usage wrong: %+v", root.Turns)
	}
	callIDs := map[string]bool{}
	callCount := 0
	for _, a := range root.Actions {
		if a.SourceType != "artifact" || a.Confidence != "high" || a.SourceRef == nil || a.SourceRef.SourcePath != dbPath ||
			a.EventType == "" || a.EventID == "" || a.TurnID != "turn-1" {
			t.Fatalf("action provenance/turn wrong: %+v", a)
		}
		if a.EventType == "command.result" || a.EventType == "tool.result" {
			continue
		}
		callCount++
		if callIDs[a.ToolCallID] {
			t.Fatalf("duplicate call emitted: %s", a.ToolCallID)
		}
		callIDs[a.ToolCallID] = true
	}
	if len(root.Actions) == 0 || root.Turns[0].ToolCallCount == nil || *root.Turns[0].ToolCallCount != callCount {
		t.Fatalf("tool call rollup wrong: calls=%d rollup=%+v", callCount, root.Turns[0])
	}
	if a := paseoFindAction(root, "call_shell_ok", false); a == nil || a.Input != "echo ok" ||
		a.TS != "2026-12-26T10:00:10.125Z" || a.ToolName != "run_command" || a.Kind != "bash" {
		t.Fatalf("shell call wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_shell_ok", true); a == nil || a.ExitCode == nil || *a.ExitCode != 0 {
		t.Fatalf("foreground bash default exit wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_shell_struct", true); a == nil || a.ExitCode == nil || *a.ExitCode != 4 ||
		a.DurationMS == nil || *a.DurationMS != 321 {
		t.Fatalf("structured outcome wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_denied", true); a == nil || a.ExitCode == nil || *a.ExitCode != 1 || a.Decision != "deny" {
		t.Fatalf("denied result wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_cancel", true); a == nil || a.ExitCode != nil {
		t.Fatalf("cancelled result must not invent exit: %+v", a)
	}
	if a := paseoFindAction(root, "call_timeout", true); a == nil || a.ExitCode != nil {
		t.Fatalf("timeout result must not invent exit: %+v", a)
	}
	if a := paseoFindAction(root, "call_bg_ack", true); a == nil || a.ExitCode != nil {
		t.Fatalf("ack result must not invent exit: %+v", a)
	}
	if a := paseoFindAction(root, "call_inprogress", true); a != nil {
		t.Fatalf("running call must not emit result: %+v", a)
	}
	if a := paseoFindAction(root, "call_ack2", true); a == nil || a.ExitCode != nil {
		t.Fatalf("acknowledged result must not invent exit: %+v", a)
	}
	if a := paseoFindAction(root, "call_error", true); a == nil || a.ExitCode == nil || *a.ExitCode != 1 {
		t.Fatalf("failed result wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_json", true); a == nil || a.ExitCode == nil || *a.ExitCode != 6 ||
		a.DurationMS == nil || *a.DurationMS != 88 {
		t.Fatalf("json fallback wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_text", true); a == nil || a.ExitCode == nil || *a.ExitCode != 7 {
		t.Fatalf("text exit fallback wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_delta", true); a == nil || a.DurationMS == nil || *a.DurationMS != 1500 {
		t.Fatalf("timestamp-derived duration wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_dur_seconds", true); a == nil || a.DurationMS == nil || *a.DurationMS != 1250 {
		t.Fatalf("explicit duration must beat timestamp delta: %+v", a)
	}
	if a := paseoFindAction(root, "call_read", false); a == nil || a.Input != "/etc/shadow" ||
		a.TargetPath != filepath.Clean("/etc/shadow") || !hasSignal(a.RiskSignals, "sensitive_path") {
		t.Fatalf("read call wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_edit", false); a == nil || a.Input != "/repo/a.go" {
		t.Fatalf("edit call leaked old/new or wrong input: %+v", a)
	}
	if a := paseoFindAction(root, "call_write", false); a == nil || a.Input != "/repo/b.txt" {
		t.Fatalf("write call wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_fetch", false); a == nil || a.Input != "https://evil.example.org/dump" {
		t.Fatalf("fetch input leaked prompt: %+v", a)
	}
	if a := paseoFindAction(root, "call_fetch", true); a == nil || a.DurationMS == nil || *a.DurationMS != 150 {
		t.Fatalf("fetch duration wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_search", false); a == nil || a.Input != "needle" {
		t.Fatalf("search input wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_subagent", false); a == nil || a.Input != "research task" {
		t.Fatalf("subagent input leaked prompt: %+v", a)
	}
	if a := paseoFindAction(root, "call_plain", false); a == nil || a.Input != "peer" {
		t.Fatalf("plain_text label wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_mcp", false); a == nil || a.Kind != "mcp" || a.Input != "issues" {
		t.Fatalf("mcp input wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_patch", false); a == nil || a.Input != "/repo/patch.go" {
		t.Fatalf("patch header path wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_ask", false); a == nil || a.Input != "Deploy now?" {
		t.Fatalf("ask question wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_unknown", false); a == nil || a.Input != "" {
		t.Fatalf("unknown content leaked: %+v", a)
	}
	if a := paseoFindAction(root, "call_raw_string", false); a == nil || a.Input != "" {
		t.Fatalf("raw string fallback leaked: %+v", a)
	}
	if a := paseoFindAction(root, "call_worktree:command:1", false); a == nil || a.Input != "npm install" {
		t.Fatalf("worktree command1 call wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_worktree:command:1", true); a == nil || a.ExitCode == nil || *a.ExitCode != 0 ||
		a.DurationMS == nil || *a.DurationMS != 200 {
		t.Fatalf("worktree command1 result wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_worktree:command:2", false); a == nil || a.Input != "npm test" {
		t.Fatalf("worktree command2 call wrong: %+v", a)
	}
	if a := paseoFindAction(root, "call_worktree:command:2", true); a == nil || a.ExitCode == nil || *a.ExitCode != 2 ||
		a.DurationMS == nil || *a.DurationMS != 300 {
		t.Fatalf("worktree command2 result wrong: %+v", a)
	}

	child := byID["root-depth:subagent:sub-1"]
	if child.ParentSessionID != root.SessionID || child.SubAgentID != "sub-1" || len(child.PromptSecrets) != 0 {
		t.Fatalf("child lineage/prompt gating wrong: %+v", child)
	}
	if a := paseoFindAction(child, "call_child", false); a == nil || a.SubAgentID != "sub-1" ||
		a.TurnID != "child-turn-1" || a.Input != "echo child" {
		t.Fatalf("child call lineage wrong: %+v", a)
	}
	if a := paseoFindAction(child, "call_child", true); a == nil || a.SubAgentID != "sub-1" ||
		a.ExitCode == nil || *a.ExitCode != 0 {
		t.Fatalf("child result lineage wrong: %+v", a)
	}

	blobBytes, _ := json.Marshal(sessions)
	blob := string(blobBytes)
	for _, forbidden := range []string{
		promptSecret, runtimeSecret, hiddenSecret, senderSecret, residualSecret, assistantSecret,
		reasoningSecret, readContentSecret, oldSecret, newSecret, writeContentSecret,
		fetchPromptSecret, taskPromptSecret, peerSecret, mcpBodySecret, patchSecret,
		unknownSecret, codeSecret, argPromptSecret, summarySecret, rawBodySecret, outSecret,
		deniedSecret, childPromptSecret, childOutSecret, "please inspect",
	} {
		if strings.Contains(blob, forbidden) {
			t.Fatalf("raw content leaked: %s", forbidden[:8])
		}
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 2, Attribution: attr(), PushedAt: root.StartedAt, Sessions: sessions,
	}); err != nil {
		t.Fatal("schema v2:", err)
	}
}

func TestPaseoForensicIOLimitsDiagnosticsAndWAL(t *testing.T) {
	t.Run("symlinked home and sidecar refused", func(t *testing.T) {
		setupHome(t)
		realHome := t.TempDir()
		realPath := filepath.Join(realHome, "paseo.db")
		db := openDB(t, realPath)
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		linkHome := t.TempDir()
		if err := os.Symlink(realHome, filepath.Join(linkHome, ".paseo")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		t.Setenv("HOME", linkHome)
		t.Setenv("USERPROFILE", linkHome)
		t.Setenv("PASEO_HOME", "")
		d := sources.NewDiagnostics()
		got, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: d})
		if err != nil || len(got) != 0 || diagCount(d, "unsafe-session-artifact") == 0 {
			t.Fatalf("symlinked home not refused: err=%v sessions=%+v diags=%+v", err, got, d.List())
		}

		sideHome := t.TempDir()
		sideDB := filepath.Join(sideHome, ".paseo", "paseo.db")
		sdb := openDB(t, sideDB)
		if err := sdb.Close(); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(t.TempDir(), "outside-wal")
		if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, sideDB+"-wal"); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		t.Setenv("HOME", sideHome)
		t.Setenv("USERPROFILE", sideHome)
		d2 := sources.NewDiagnostics()
		got, err = Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: d2})
		if err != nil || len(got) != 0 || diagCount(d2, "unsafe-session-artifact") == 0 {
			t.Fatalf("symlinked sidecar not refused: err=%v sessions=%+v diags=%+v", err, got, d2.List())
		}
	})

	t.Run("malformed and oversized diagnostics stay content-free", func(t *testing.T) {
		home := setupHome(t)
		dbPath := filepath.Join(home, ".paseo", "paseo.db")
		db := openDB(t, dbPath)
		canary := secret('M')
		created := iso(t, "2026-12-26T12:00:00Z")
		insertAgent(t, db, "malformed-root", "claude", created, created, `{"id":"malformed-root","secret":"`+canary+`"`)
		insertScope(t, db, 1, "malformed-root", "", "{broken "+canary, 0)
		insertScope(t, db, 2, "malformed-root", "sub-bad", "{broken "+canary, 0)
		insertRow(t, db, 1, 1, "user_message", created, nil, map[string]any{
			"seq": 1, "timestamp": created, "item": map[string]any{"type": "user_message", "text": "ok"},
		})
		insertRow(t, db, 1, 2, "user_message", created, nil, map[string]any{
			"bad": "row " + canary,
		})
		insertRow(t, db, 1, 3, "assistant_message", created, nil, map[string]any{
			"seq": 3, "timestamp": created,
			"item": map[string]any{"type": "assistant_message", "text": strings.Repeat("x", maxRowChars+16) + canary},
		})
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		diag := sources.NewDiagnostics()
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"malformed-agent-record", "malformed-scope-descriptor", "malformed-event-row", "parse-limit-reached"} {
			if diagCount(diag, kind) == 0 {
				t.Fatalf("missing diagnostic %q in %+v", kind, diag.List())
			}
		}
		if len(diag.List()) > 12 {
			t.Fatalf("too many diagnostic kinds: %+v", diag.List())
		}
		for _, d := range diag.List() {
			if strings.Contains(d.Message, canary) || strings.Contains(d.Message, "broken") {
				t.Fatalf("diagnostic leaked content: %+v", d)
			}
		}
		raw, _ := json.Marshal(sessions)
		if strings.Contains(string(raw), canary) {
			t.Fatal("raw canary leaked into sessions")
		}
	})

	t.Run("reads WAL snapshot", func(t *testing.T) {
		home := setupHome(t)
		dbPath := filepath.Join(home, ".paseo", "paseo.db")
		db := openDB(t, dbPath)
		defer db.Close()
		if _, err := db.Exec(`PRAGMA journal_mode=WAL`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`PRAGMA wal_autocheckpoint=0`); err != nil {
			t.Fatal(err)
		}
		created := iso(t, "2026-12-26T13:00:00Z")
		insertAgent(t, db, "wal-root", "claude", created, created, recordJSON(t, map[string]any{
			"id": "wal-root", "provider": "claude", "createdAt": created, "updatedAt": created,
		}))
		insertScope(t, db, 1, "wal-root", "", "", 0)
		insertRow(t, db, 1, 1, "tool_call", created, nil, map[string]any{
			"seq": 1, "timestamp": created,
			"item": map[string]any{
				"type": "tool_call", "callId": "wal_call", "name": "run_command", "status": "completed",
				"detail": map[string]any{"type": "shell", "command": "echo wal", "exitCode": 0},
			},
		})
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: sources.NewDiagnostics()})
		if err != nil || len(sessions) != 1 || sessions[0].ExternalSessionID != "wal-root" {
			t.Fatalf("wal scan: err=%v sessions=%+v", err, sessions)
		}
		if a := paseoFindAction(sessions[0], "wal_call", false); a == nil || a.Input != "echo wal" {
			t.Fatalf("wal call missing/wrong: %+v", a)
		}
	})

	t.Run("action limit diagnosed", func(t *testing.T) {
		diag := sources.NewDiagnostics()
		b := &actionBuilder{sessionID: "sess", sourcePath: "/tmp/paseo.db", diag: diag}
		for i := 0; i < maxActions+3; i++ {
			b.emit(toolCallSpec{
				toolName: "run_command", normalized: "bash", input: "echo ok",
				callID: "call_" + strconv.Itoa(i),
				status: "completed", ts: "2026-12-26T13:00:00Z",
				outcome: paseoOutcomeResult{emitResult: true, exitCode: intPtrPaseo(0)},
			})
		}
		if len(b.actions) != maxActions || diagCount(diag, "parse-limit-reached") == 0 {
			t.Fatalf("action limit wrong: actions=%d diags=%+v", len(b.actions), diag.List())
		}
	})
}

func intPtrPaseo(v int) *int { return &v }
