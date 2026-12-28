package hooksinstall

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallPreservesExistingAndIdempotent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	tokenFile := filepath.Join(dir, "enforce.token")
	os.WriteFile(tokenFile, []byte("SECRET_TOKEN_VALUE\n"), 0o600)
	existing := `{"model":"opus","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo other-hook"}]}]}}`
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallClaude(path, "http://127.0.0.1:8790", tokenFile); err != nil {
		t.Fatal(err)
	}
	if err := InstallClaude(path, "http://127.0.0.1:8790", tokenFile); err != nil {
		t.Fatal(err) // idempotent
	}
	data, _ := os.ReadFile(path)
	var doc map[string]any
	json.Unmarshal(data, &doc)
	if doc["model"] != "opus" {
		t.Fatal("existing settings must be preserved")
	}
	pre := doc["hooks"].(map[string]any)["PreToolUse"].([]any)
	if len(pre) != 2 {
		t.Fatalf("expected other-hook + one aperture hook, got %d", len(pre))
	}
	if !strings.Contains(string(data), marker) {
		t.Fatal("marker missing")
	}
	if !strings.Contains(string(data), "fail closed") {
		t.Fatal("fail-closed fallback missing")
	}
	var handlerCheck map[string]any
	if err := json.Unmarshal(data, &handlerCheck); err != nil {
		t.Fatal(err)
	}
	preHookGroups := handlerCheck["hooks"].(map[string]any)["PreToolUse"].([]any)
	foundOnFailure := false
	for _, group := range preHookGroups {
		gm, _ := group.(map[string]any)
		hs, _ := gm["hooks"].([]any)
		for _, h := range hs {
			hm, _ := h.(map[string]any)
			if c, _ := hm["command"].(string); strings.Contains(c, marker) && hm["onFailure"] == "block" {
				foundOnFailure = true
			}
		}
	}
	if !foundOnFailure {
		t.Fatal("Claude PreToolUse must set onFailure:block")
	}
	if strings.Contains(string(data), "SECRET_TOKEN_VALUE") {
		t.Fatal("raw token value must never be embedded in agent config")
	}
	if !configReferencesTokenFile(data, tokenFile) {
		t.Fatal("token file path missing from generated hook")
	}
}

func configReferencesTokenFile(data []byte, tokenFile string) bool {
	return configStringContains(data, "TOKEN_FILE="+pyEncodedString(tokenFile))
}

func configStringContains(data []byte, needle string) bool {
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return false
	}
	var walk func(any) bool
	walk = func(v any) bool {
		switch x := v.(type) {
		case string:
			return strings.Contains(x, needle)
		case []any:
			for _, child := range x {
				if walk(child) {
					return true
				}
			}
		case map[string]any:
			for _, child := range x {
				if walk(child) {
					return true
				}
			}
		}
		return false
	}
	return walk(doc)
}

func pluginReferencesTokenFile(data []byte, tokenFile string) bool {
	return strings.Contains(string(data), "const TOKEN_FILE = "+pyString(tokenFile)+";")
}

func TestUninstallRemovesOnlyOurs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	os.WriteFile(path, []byte(`{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo keep"}]}]}}`), 0o600)
	InstallClaude(path, "http://127.0.0.1:8790", "")
	if err := UninstallClaude(path); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), marker) {
		t.Fatal("aperture hook must be removed")
	}
	if !strings.Contains(string(data), "echo keep") {
		t.Fatal("other hooks must survive")
	}
}

func TestMalformedSettingsRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	os.WriteFile(path, []byte("not json"), 0o600)
	if err := InstallClaude(path, "http://x", ""); err == nil {
		t.Fatal("must refuse to touch malformed settings")
	}
	data, _ := os.ReadFile(path)
	if string(data) != "not json" {
		t.Fatal("malformed file was modified")
	}
}
