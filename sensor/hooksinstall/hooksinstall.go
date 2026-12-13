// Package hooksinstall wires agent harness hooks to the local decision
// endpoint (opt-in — this is the ONE sensor command that writes agent
// config, and it says so). Claude Code PreToolUse hook: POST the tool
// call to the endpoint, render deny/ask from the decision.
package hooksinstall

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// InstallClaude adds the PreToolUse hook to ~/.claude/settings.json,
// preserving all existing settings. Idempotent: re-running replaces the
// Aperture hook entry, never duplicates it.
func InstallClaude(settingsPath, endpoint, token string) error {
	var doc map[string]any
	if data, err := os.ReadFile(settingsPath); err == nil {
		if err := json.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("hooks: existing settings malformed, refusing to touch: %w", err)
		}
	} else if os.IsNotExist(err) {
		doc = map[string]any{}
	} else {
		return err
	}

	command := buildCommand(endpoint, token)
	entry := map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": command,
		}},
	}

	hooks, _ := doc["hooks"].(map[string]any)
	if hooks == nil {
		hooks = map[string]any{}
	}
	pre, _ := hooks["PreToolUse"].([]any)
	// Drop any previous Aperture entry (identified by the marker).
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
	hooks["PreToolUse"] = append(kept, entry)
	// UserPromptSubmit: prompt-secret prevention (plan Layer 2). The
	// prompt is scanned locally BEFORE submission; secret-shaped content
	// blocks with an explanation. Fail-open on endpoint outage for THIS
	// hook only (blocking all prompts on a dead endpoint would make the
	// agent unusable; the detection layer still records exposures).
	promptEntry := map[string]any{
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": buildPromptCommand(endpoint, token),
		}},
	}
	sub, _ := hooks["UserPromptSubmit"].([]any)
	var keptSub []any
	for _, e := range sub {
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
		keptSub = append(keptSub, e)
	}
	hooks["UserPromptSubmit"] = append(keptSub, promptEntry)
	doc["hooks"] = hooks

	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o755); err != nil {
		return err
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(settingsPath, out, 0o600)
}

const marker = "aperture-decision-hook"

func containsMarker(s string) bool {
	return len(s) > 0 && indexOf(s, marker) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// buildCommand renders the hook with the marker comment for idempotence.
func buildCommand(endpoint, token string) string {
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
    body=json.dumps({"agentId":"claude-code:default","toolName":d.get("tool_name",""),"toolClass":"","riskSignals":[],"command":cmd}).encode()
    req=urllib.request.Request("` + endpoint + `/decide",body,{"Content-Type":"application/json"` + header + `})
    r=json.load(urllib.request.urlopen(req,timeout=2))
    dec=r.get("decision","hold")
    pd="deny" if dec=="block" else ("allow" if dec=="allow" else "ask")
    print(json.dumps({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":pd,"permissionDecisionReason":"Aperture "+r.get("rule","")}}))
except Exception:
    print(json.dumps({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"Aperture endpoint unreachable - fail closed"}}))'`
}

// buildPromptCommand renders the UserPromptSubmit hook: scan the prompt
// at the loopback endpoint; block submission when secret-shaped content
// is present. Marker comment keeps install idempotent.
func buildPromptCommand(endpoint, token string) string {
	header := ""
	if token != "" {
		header = `,"Authorization":"Bearer ` + token + `"`
	}
	return `# ` + marker + `
python3 -c 'import json,sys,urllib.request
try:
    d=json.load(sys.stdin)
    body=json.dumps({"prompt":d.get("prompt","")}).encode()
    req=urllib.request.Request("` + endpoint + `/scan-prompt",body,{"Content-Type":"application/json"` + header + `})
    r=json.load(urllib.request.urlopen(req,timeout=2))
    if r.get("decision")=="hold":
        print(json.dumps({"decision":"block","reason":"Aperture: credential-shaped content in prompt ("+",".join(r.get("patterns",[]))+"). Remove the secret or vault it first: aperture-sensor secrets vault-push"}))
except Exception:
    pass'`
}

// UninstallClaude removes the Aperture hook entry, leaving everything else.
func UninstallClaude(settingsPath string) error {
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	hooks, _ := doc["hooks"].(map[string]any)
	if hooks == nil {
		return nil
	}
	pre, _ := hooks["PreToolUse"].([]any)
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
	hooks["PreToolUse"] = kept
	// Remove our UserPromptSubmit entry too.
	sub, _ := hooks["UserPromptSubmit"].([]any)
	var keptSub []any
	for _, e := range sub {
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
		keptSub = append(keptSub, e)
	}
	hooks["UserPromptSubmit"] = keptSub
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(settingsPath, out, 0o600)
}
