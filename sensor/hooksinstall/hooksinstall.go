// Package hooksinstall wires agent harness hooks to the local decision
// endpoint (opt-in — this is the ONE sensor command that writes agent
// config, and it says so). Claude Code PreToolUse hook: POST the tool
// call to the endpoint, render deny/ask from the decision.
package hooksinstall

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
)

// InstallClaude adds the PreToolUse hook to ~/.claude/settings.json,
// preserving all existing settings. Idempotent: re-running replaces the
// Aperture hook entry, never duplicates it.
func InstallClaude(settingsPath, endpoint, tokenFile string) error {
	_, err := installClaudeOpt(settingsPath, endpoint, tokenFile, false)
	return err
}

func installClaudeOpt(settingsPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	return installClaudeWithScope(settingsPath, endpoint, tokenFile, dryRun, false)
}

func installClaudeManagedOpt(settingsPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	return installClaudeWithScope(settingsPath, endpoint, tokenFile, dryRun, true)
}

func installClaudeWithScope(settingsPath, endpoint, tokenFile string, dryRun, managed bool) (bool, error) {
	var doc map[string]any
	if data, err := os.ReadFile(settingsPath); err == nil {
		if err := json.Unmarshal(data, &doc); err != nil {
			return false, fmt.Errorf("hooks: existing settings malformed, refusing to touch: %w", err)
		}
	} else if os.IsNotExist(err) {
		doc = map[string]any{}
	} else {
		return false, err
	}

	command := buildCommand(endpoint, tokenFile)
	entry := map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"type":      "command",
			"command":   command,
			"onFailure": "block",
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
			"command": buildPromptCommand(endpoint, tokenFile),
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
	if managed {
		// Claude Desktop reads Claude Code managed settings (including this
		// drop-in). Keep parentSettingsBehavior=merge when absent so Claude
		// Desktop's own parent policy is merged instead of ignored once the
		// device has managed settings; preserve an explicit existing value.
		if _, exists := doc["parentSettingsBehavior"]; !exists {
			doc["parentSettingsBehavior"] = "merge"
		}
	}
	return writeDocOpt(settingsPath, doc, dryRun)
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

func pyString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// pyEncodedString returns a Python expression for s using only ASCII base64.
// Generated hook commands are embedded in JSON configs and shell-quoted
// Python snippets; avoiding raw path/URL bytes prevents Windows backslash
// escape errors, JSON double-escaping, and shell metacharacter injection.
func pyEncodedString(s string) string {
	encoded := base64.StdEncoding.EncodeToString([]byte(s))
	return `base64.b64decode(` + pyString(encoded) + `).decode("utf-8","surrogateescape")`
}

func pyAuthHeaders(tokenFile string) string {
	return "TOKEN_FILE=" + pyEncodedString(tokenFile) + `
def _headers():
    h={"Content-Type":"application/json"}
    try:
        with open(TOKEN_FILE,encoding="utf-8") as f:
            t=f.read().strip()
        if t:
            h["Authorization"]="Bearer "+t
    except Exception:
        pass
    return h
def _open(req):
    return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=2)
`
}

// buildCommand renders the hook with the marker comment for idempotence.
// It embeds only an encoded token-file path; the bearer value is read at
// execution.
func buildCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") or {}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    body=json.dumps({"agentId":"claude-code:default","toolName":d.get("tool_name",""),"toolClass":"","riskSignals":[],"command":cmd}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    pd="deny" if dec=="block" else ("allow" if dec=="allow" else "ask")
    print(json.dumps({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":pd,"permissionDecisionReason":"Aperture "+r.get("rule","")}}))
except Exception:
    print(json.dumps({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"Aperture endpoint unreachable - fail closed"}}))'`
}

// buildPromptCommand renders the UserPromptSubmit hook: scan the prompt
// at the loopback endpoint; block submission when secret-shaped content
// is present. Marker comment keeps install idempotent.
func buildPromptCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    body=json.dumps({"prompt":d.get("prompt","")}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
    r=json.load(_open(req))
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
