// Multi-tool hook installation (plan E2): the same opt-in, announced,
// idempotent, reversible pattern as Claude Code, extended to Codex and
// Gemini CLI. Every hook posts the tool call to the local decision
// endpoint and renders deny/ask from the decision.
//
// Harness differences that matter (verified against vendor docs):
//   - Codex: ~/.codex/hooks.json, PreToolUse, Claude-compatible output
//     shape, timeout in SECONDS. "ask" is not supported (parsed but
//     fails the hook and CONTINUES the call) — holds therefore render
//     as deny with the approval instruction. onFailure:"block" makes a
//     crashed/unreachable hook fail closed (Codex >= 0.173).
//   - Gemini: ~/.gemini/settings.json, BeforeTool, top-level
//     {"decision":"deny","reason":…}, timeout in MILLISECONDS. Hook
//     crash/timeout is a warning and the tool RUNS (harness fail-open;
//     our script exits 2 on any error so the reachable failure modes
//     still block — documented limit).
package hooksinstall

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

//go:embed opencode_plugin.js
var opencodePluginTemplate string

// loadDoc reads a JSON config, refusing to touch malformed files.
func loadDoc(path string) (map[string]any, error) {
	var doc map[string]any
	if data, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(data, &doc); err != nil {
			return nil, fmt.Errorf("hooks: existing config malformed, refusing to touch: %w", err)
		}
	} else if os.IsNotExist(err) {
		doc = map[string]any{}
	} else {
		return nil, err
	}
	return doc, nil
}

func writeDoc(path string, doc map[string]any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, 0o600)
}

// upsertHook replaces any previous Aperture entry (marker-identified)
// in hooks[event] and appends the new one. Other hooks are untouched.
func upsertHook(doc map[string]any, event string, entry map[string]any) {
	hooks, _ := doc["hooks"].(map[string]any)
	if hooks == nil {
		hooks = map[string]any{}
	}
	pre, _ := hooks[event].([]any)
	var kept []any
	for _, e := range pre {
		if m, ok := e.(map[string]any); ok {
			if hs, ok := m["hooks"].([]any); ok {
				isOurs := false
				for _, h := range hs {
					if hm, ok := h.(map[string]any); ok {
						if c, ok := hm["command"].(string); ok && containsMarker(c) {
							isOurs = true
						}
					}
				}
				if isOurs {
					continue
				}
			}
		}
		kept = append(kept, e)
	}
	hooks[event] = append(kept, entry)
	doc["hooks"] = hooks
}

// removeHook drops marker-identified entries from hooks[event].
func removeHook(doc map[string]any, event string) {
	hooks, _ := doc["hooks"].(map[string]any)
	if hooks == nil {
		return
	}
	pre, _ := hooks[event].([]any)
	var kept []any
	for _, e := range pre {
		if m, ok := e.(map[string]any); ok {
			if hs, ok := m["hooks"].([]any); ok {
				isOurs := false
				for _, h := range hs {
					if hm, ok := h.(map[string]any); ok {
						if c, ok := hm["command"].(string); ok && containsMarker(c) {
							isOurs = true
						}
					}
				}
				if isOurs {
					continue
				}
			}
		}
		kept = append(kept, e)
	}
	hooks[event] = kept
}

// ── OpenCode ─────────────────────────────────────────────────────────

// InstallOpenCode writes the decision plugin to the user plugin dir
// (~/.config/opencode/plugin/aperture-decision.js — auto-loaded) and
// registers it in opencode.json's plugins array if that file exists.
// The plugin file is OURS (not agent source); the config edit is
// announced by the CLI like every hooks install.
func InstallOpenCode(configDir, endpoint, token string) error {
	pluginDir := filepath.Join(configDir, "plugin")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		return err
	}
	js := strings.ReplaceAll(opencodePluginTemplate, "__APERTURE_ENDPOINT__", endpoint)
	js = strings.ReplaceAll(js, "__APERTURE_TOKEN__", token)
	if err := os.WriteFile(filepath.Join(pluginDir, "aperture-decision.js"), []byte(js), 0o600); err != nil {
		return err
	}
	// Register in opencode.json when present (some versions require
	// explicit registration; the plugin dir auto-load covers the rest).
	for _, name := range []string{"opencode.json", "opencode.jsonc"} {
		path := filepath.Join(configDir, name)
		if _, err := os.Stat(path); err != nil {
			continue
		}
		doc, err := loadDoc(path)
		if err != nil {
			return err
		}
		plugins, _ := doc["plugins"].([]any)
		entry := "./plugin/aperture-decision.js"
		found := false
		for _, p := range plugins {
			if s, ok := p.(string); ok && strings.Contains(s, "aperture-decision") {
				found = true
			}
		}
		if !found {
			doc["plugins"] = append(plugins, entry)
			if err := writeDoc(path, doc); err != nil {
				return err
			}
		}
		break
	}
	return nil
}

// UninstallOpenCode removes the plugin file and its config registration.
func UninstallOpenCode(configDir string) error {
	pluginPath := filepath.Join(configDir, "plugin", "aperture-decision.js")
	if err := os.Remove(pluginPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, name := range []string{"opencode.json", "opencode.jsonc"} {
		path := filepath.Join(configDir, name)
		if _, err := os.Stat(path); err != nil {
			continue
		}
		doc, err := loadDoc(path)
		if err != nil {
			return err
		}
		plugins, _ := doc["plugins"].([]any)
		var kept []any
		for _, p := range plugins {
			if s, ok := p.(string); ok && strings.Contains(s, "aperture-decision") {
				continue
			}
			kept = append(kept, p)
		}
		doc["plugins"] = kept
		if err := writeDoc(path, doc); err != nil {
			return err
		}
		break
	}
	return nil
}

// ── Codex ────────────────────────────────────────────────────────────

// InstallCodex adds the PreToolUse hook to ~/.codex/hooks.json.
// Codex requires interactive trust review (/hooks) before a new hook
// runs — the installer says so.
func InstallCodex(hooksPath, endpoint, token string) error {
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return err
	}
	upsertHook(doc, "PreToolUse", map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"type":      "command",
			"command":   buildCodexCommand(endpoint, token),
			"timeout":   10, // seconds (Codex convention)
			"onFailure": "block",
		}},
	})
	return writeDoc(hooksPath, doc)
}

// UninstallCodex removes the Aperture hook, leaving everything else.
func UninstallCodex(hooksPath string) error {
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return err
	}
	removeHook(doc, "PreToolUse")
	return writeDoc(hooksPath, doc)
}

// buildCodexCommand: Claude-compatible deny shape; hold renders as
// deny (Codex has no "ask"); any script error exits 2 (block) so an
// unreachable endpoint fails closed even on older Codex versions.
func buildCodexCommand(endpoint, token string) string {
	header := ""
	if token != "" {
		header = `,"Authorization":"Bearer ` + token + `"`
	}
	return `# ` + marker + `
python3 -c 'import json,sys,urllib.request
try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") or {}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    body=json.dumps({"agentId":"codex:default","toolName":d.get("tool_name",""),"toolClass":"","riskSignals":[],"command":cmd}).encode()
    req=urllib.request.Request("` + endpoint + `/decide",body,{"Content-Type":"application/json"` + header + `})
    r=json.load(urllib.request.urlopen(req,timeout=2))
    dec=r.get("decision","hold")
    if dec=="allow":
        print(json.dumps({}))
    else:
        reason="Aperture "+r.get("rule","")
        if dec=="hold":
            reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
        print(json.dumps({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":reason}}))
except Exception:
    sys.stderr.write("Aperture endpoint unreachable - fail closed")
    sys.exit(2)'`
}

// ── Gemini CLI ───────────────────────────────────────────────────────

// InstallGemini adds the BeforeTool hook to ~/.gemini/settings.json.
func InstallGemini(settingsPath, endpoint, token string) error {
	doc, err := loadDoc(settingsPath)
	if err != nil {
		return err
	}
	upsertHook(doc, "BeforeTool", map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"name":    "aperture-decision",
			"type":    "command",
			"command": buildGeminiCommand(endpoint, token),
			"timeout": 10000, // milliseconds (Gemini convention)
		}},
	})
	return writeDoc(settingsPath, doc)
}

// UninstallGemini removes the Aperture hook, leaving everything else.
func UninstallGemini(settingsPath string) error {
	doc, err := loadDoc(settingsPath)
	if err != nil {
		return err
	}
	removeHook(doc, "BeforeTool")
	return writeDoc(settingsPath, doc)
}

// buildGeminiCommand: top-level decision shape; hold renders as deny
// with the approval instruction (Gemini has no "ask" either); script
// errors exit 2 (system block). Harness-level crash/timeout remains
// fail-open in Gemini itself — a documented limit, not ours to fix.
func buildGeminiCommand(endpoint, token string) string {
	header := ""
	if token != "" {
		header = `,"Authorization":"Bearer ` + token + `"`
	}
	return `# ` + marker + `
python3 -c 'import json,sys,urllib.request
try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") or {}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    body=json.dumps({"agentId":"gemini-cli:default","toolName":d.get("tool_name",""),"toolClass":"","riskSignals":[],"command":cmd}).encode()
    req=urllib.request.Request("` + endpoint + `/decide",body,{"Content-Type":"application/json"` + header + `})
    r=json.load(urllib.request.urlopen(req,timeout=2))
    dec=r.get("decision","hold")
    if dec=="allow":
        print(json.dumps({"decision":"allow"}))
    else:
        reason="Aperture "+r.get("rule","")
        if dec=="hold":
            reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
        print(json.dumps({"decision":"deny","reason":reason}))
except Exception:
    sys.stderr.write("Aperture endpoint unreachable - fail closed")
    sys.exit(2)'`
}
