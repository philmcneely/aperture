package hooksinstall

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPromptHookInstalledAndRemoved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	os.WriteFile(path, []byte(`{"hooks":{"UserPromptSubmit":[{"hooks":[{"type":"command","command":"echo other-prompt-hook"}]}]}}`), 0o600)

	if err := InstallClaude(path, "http://127.0.0.1:8790", ""); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var doc map[string]any
	json.Unmarshal(data, &doc)
	hooks := doc["hooks"].(map[string]any)
	sub := hooks["UserPromptSubmit"].([]any)
	if len(sub) != 2 {
		t.Fatalf("expected other hook + ours, got %d", len(sub))
	}
	if !configStringContains(data, pyEncodedString("http://127.0.0.1:8790/scan-prompt")) {
		t.Fatal("prompt hook must call scan-prompt")
	}
	if !strings.Contains(string(data), "vault-push") {
		t.Fatal("block reason must guide to vault-push")
	}
	// Idempotent reinstall.
	InstallClaude(path, "http://127.0.0.1:8790", "")
	data, _ = os.ReadFile(path)
	json.Unmarshal(data, &doc)
	sub = doc["hooks"].(map[string]any)["UserPromptSubmit"].([]any)
	if len(sub) != 2 {
		t.Fatalf("reinstall must not duplicate: %d", len(sub))
	}
	// Uninstall removes both our hooks, keeps others.
	if err := UninstallClaude(path); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(path)
	if strings.Contains(string(data), marker) {
		t.Fatal("our hooks must be removed")
	}
	if !strings.Contains(string(data), "echo other-prompt-hook") {
		t.Fatal("other hooks must survive")
	}
}
