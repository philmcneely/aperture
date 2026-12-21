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
	_, err := writeDocOpt(path, doc, false)
	return err
}

// writeDocOpt preserves the first pre-Aperture config as <path>.aperture.bak
// and writes atomically with mode 0600. Dry-run compares intent without
// touching the filesystem.
func writeDocOpt(path string, doc map[string]any, dryRun bool) (bool, error) {
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return false, err
	}
	return writeRawOpt(path, append(out, '\n'), dryRun)
}

func writeRawOpt(path string, data []byte, dryRun bool) (bool, error) {
	existing, readErr := os.ReadFile(path)
	if readErr == nil && string(existing) == string(data) {
		return false, nil
	}
	if readErr != nil && !os.IsNotExist(readErr) {
		return false, readErr
	}
	if dryRun {
		return true, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	if readErr == nil {
		backup := path + ".aperture.bak"
		if _, err := os.Stat(backup); os.IsNotExist(err) {
			if err := os.WriteFile(backup, existing, 0o600); err != nil {
				return false, fmt.Errorf("hooks: backup existing config: %w", err)
			}
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".aperture-hook-*")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return false, err
	}
	return true, nil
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
func InstallOpenCode(configDir, endpoint, tokenFile string) error {
	_, err := installOpenCodeOpt(configDir, endpoint, tokenFile, false)
	return err
}

func installOpenCodeOpt(configDir, endpoint, tokenFile string, dryRun bool) (bool, error) {
	pluginPath := filepath.Join(configDir, "plugin", "aperture-decision.js")
	replacements := strings.NewReplacer(
		"__APERTURE_ENDPOINT__", pyString(endpoint),
		"__APERTURE_TOKEN_FILE__", pyString(tokenFile),
	)
	js := replacements.Replace(opencodePluginTemplate)

	// Validate/update the optional registration document in memory first so
	// malformed config never leaves a half-installed plugin behind.
	var configPath string
	var configDoc map[string]any
	for _, name := range []string{"opencode.json", "opencode.jsonc"} {
		path := filepath.Join(configDir, name)
		if _, err := os.Stat(path); err != nil {
			continue
		}
		doc, err := loadDoc(path)
		if err != nil {
			return false, err
		}
		plugins, _ := doc["plugins"].([]any)
		found := false
		for _, p := range plugins {
			if s, ok := p.(string); ok && strings.Contains(s, "aperture-decision") {
				found = true
			}
		}
		if !found {
			doc["plugins"] = append(plugins, "./plugin/aperture-decision.js")
		}
		configPath, configDoc = path, doc
		break
	}

	pluginChanged, err := writeRawOpt(pluginPath, []byte(js), dryRun)
	if err != nil {
		return false, err
	}
	configChanged := false
	if configPath != "" {
		configChanged, err = writeDocOpt(configPath, configDoc, dryRun)
		if err != nil {
			return false, err
		}
	}
	return pluginChanged || configChanged, nil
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
func InstallCodex(hooksPath, endpoint, tokenFile string) error {
	_, err := installCodexOpt(hooksPath, endpoint, tokenFile, false)
	return err
}

func installCodexOpt(hooksPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return false, err
	}
	upsertHook(doc, "PreToolUse", map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"type":      "command",
			"command":   buildCodexCommand(endpoint, tokenFile),
			"timeout":   10, // seconds (Codex convention)
			"onFailure": "block",
		}},
	})
	// UserPromptSubmit secret prevention fails open if the local endpoint is
	// unavailable by design; the script catches errors and exits 0.
	upsertHook(doc, "UserPromptSubmit", map[string]any{
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": buildPromptCommand(endpoint, tokenFile),
			"timeout": 10,
		}},
	})
	return writeDocOpt(hooksPath, doc, dryRun)
}

// UninstallCodex removes the Aperture hooks, leaving everything else.
func UninstallCodex(hooksPath string) error {
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return err
	}
	removeHook(doc, "PreToolUse")
	removeHook(doc, "UserPromptSubmit")
	return writeDoc(hooksPath, doc)
}

// buildCodexCommand: Claude-compatible deny shape; hold renders as
// deny (Codex has no "ask"); any script error exits 2 (block) so an
// unreachable endpoint fails closed even on older Codex versions.
func buildCodexCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") or {}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    body=json.dumps({"agentId":"codex:default","toolName":d.get("tool_name",""),"toolClass":"","riskSignals":[],"command":cmd}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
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
func InstallGemini(settingsPath, endpoint, tokenFile string) error {
	_, err := installGeminiOpt(settingsPath, endpoint, tokenFile, false)
	return err
}

func installGeminiOpt(settingsPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(settingsPath)
	if err != nil {
		return false, err
	}
	upsertHook(doc, "BeforeTool", map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"name":    "aperture-decision",
			"type":    "command",
			"command": buildGeminiCommand(endpoint, tokenFile),
			"timeout": 10000, // milliseconds (Gemini convention)
		}},
	})
	// BeforeAgent (Gemini's prompt-submit equivalent) scans prompts for
	// credential shapes locally. It fails open if the endpoint is unavailable.
	upsertHook(doc, "BeforeAgent", map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"name":    "aperture-prompt-secret",
			"type":    "command",
			"command": buildGeminiPromptCommand(endpoint, tokenFile),
			"timeout": 10000,
		}},
	})
	return writeDocOpt(settingsPath, doc, dryRun)
}

// UninstallGemini removes the Aperture hooks, leaving everything else.
func UninstallGemini(settingsPath string) error {
	doc, err := loadDoc(settingsPath)
	if err != nil {
		return err
	}
	removeHook(doc, "BeforeTool")
	removeHook(doc, "BeforeAgent")
	return writeDoc(settingsPath, doc)
}

// buildGeminiCommand: top-level decision shape; hold renders as deny
// with the approval instruction (Gemini has no "ask" either); script
// errors exit 2 (system block). Harness-level crash/timeout remains
// fail-open in Gemini itself — a documented limit, not ours to fix.
func buildGeminiCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") or {}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    body=json.dumps({"agentId":"gemini-cli:default","toolName":d.get("tool_name",""),"toolClass":"","riskSignals":[],"command":cmd}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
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

// buildGeminiPromptCommand renders the BeforeAgent prompt-secret hook:
// deny credential-shaped prompts before planning; fail open on endpoint
// outage by design (the script catches errors and exits 0 silently).
func buildGeminiPromptCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    body=json.dumps({"prompt":d.get("prompt","")}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
    r=json.load(_open(req))
    if r.get("decision")=="hold":
        pats=",".join(r.get("patterns",[]))
        reason="Aperture: credential-shaped content in prompt ("+pats+"). Remove the secret or vault it first: aperture-sensor secrets vault-push"
        print(json.dumps({"decision":"deny","reason":reason}))
except Exception:
    pass'`
}
