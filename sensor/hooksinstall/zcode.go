package hooksinstall

import (
	"fmt"
)

// ZCode user hooks live in ~/.zcode/cli/config.json under
// hooks.events.<Event> as matcher groups containing process/command entries.
// The generated process hooks call python3 directly with the script as argv,
// avoiding shell quoting and Windows shell differences entirely. PreToolUse
// sets onError:"deny" so crashes/timeouts/malformed output fail closed;
// UserPromptSubmit intentionally fails open on endpoint outage by design.

func buildZCodeDecisionScript(endpoint, tokenFile string) string {
	return `# ` + marker + `
import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") if isinstance(d.get("tool_input"),dict) else {}
    if not ti and isinstance(d.get("toolInput"),dict):
        ti=d.get("toolInput")
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    target=""
    if isinstance(ti,dict):
        for key in ("file_path","filePath","path"):
            v=ti.get(key)
            if isinstance(v,str) and v:
                target=v
                break
    tool=d.get("tool_name") or d.get("toolName") or ""
    body=json.dumps({"agentId":"zcode:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec=="allow":
        sys.exit(0)
    reason="Aperture "+str(r.get("rule",""))
    if dec=="hold":
        reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
    print(json.dumps({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":reason}}))
except SystemExit:
    raise
except Exception:
    print(json.dumps({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Aperture endpoint unreachable - fail closed"}}))`
}

func buildZCodePromptScript(endpoint, tokenFile string) string {
	return `# ` + marker + `
import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    prompt=d.get("prompt","")
    if not isinstance(prompt,str): prompt=""
    body=json.dumps({"prompt":prompt}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
    r=json.load(_open(req))
    if r.get("decision")=="hold":
        pats=",".join(r.get("patterns",[]))
        reason="Aperture: credential-shaped content in prompt ("+pats+"). Remove the secret or vault it first: aperture-sensor secrets vault-push"
        print(json.dumps({"decision":"block","reason":reason}))
except Exception:
    pass`
}

func zcodeProcessEntry(script string, failClosed bool) map[string]any {
	hook := map[string]any{
		"type":      "process",
		"command":   "python3",
		"args":      []any{"-c", script},
		"timeoutMs": 10000,
	}
	if failClosed {
		hook["onError"] = "deny"
	}
	return map[string]any{
		"matcher": "*",
		"hooks":   []any{hook},
	}
}

func upsertZCodeEvent(events map[string]any, event string, entry map[string]any) error {
	raw, exists := events[event]
	var current []any
	if exists && raw != nil {
		arr, ok := raw.([]any)
		if !ok {
			return fmt.Errorf("hooks: existing zcode hooks.events.%s is malformed, refusing to touch", event)
		}
		current = arr
	}
	kept := make([]any, 0, len(current)+1)
	for _, item := range current {
		if containsMarkerValue(item) {
			continue
		}
		kept = append(kept, item)
	}
	events[event] = append(kept, entry)
	return nil
}

func removeZCodeEvent(events map[string]any, event string) {
	raw, _ := events[event].([]any)
	kept := make([]any, 0, len(raw))
	for _, item := range raw {
		if !containsMarkerValue(item) {
			kept = append(kept, item)
		}
	}
	if len(kept) == 0 {
		delete(events, event)
		return
	}
	events[event] = kept
}

func zcodeEventInstalled(events map[string]any, event string) bool {
	arr, _ := events[event].([]any)
	for _, item := range arr {
		if containsMarkerValue(item) {
			return true
		}
	}
	return false
}

func InstallZCode(configPath, endpoint, tokenFile string) error {
	_, err := installZCodeOpt(configPath, endpoint, tokenFile, false)
	return err
}

func installZCodeOpt(configPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(configPath)
	if err != nil {
		return false, err
	}
	hooks := map[string]any{}
	if raw, exists := doc["hooks"]; exists && raw != nil {
		existing, ok := raw.(map[string]any)
		if !ok {
			return false, fmt.Errorf("hooks: existing zcode hooks field is malformed, refusing to touch")
		}
		hooks = existing
	}
	if raw, exists := hooks["enabled"]; exists && raw != nil {
		if _, ok := raw.(bool); !ok {
			return false, fmt.Errorf("hooks: existing zcode hooks.enabled is malformed, refusing to touch")
		}
	}
	events := map[string]any{}
	if raw, exists := hooks["events"]; exists && raw != nil {
		existing, ok := raw.(map[string]any)
		if !ok {
			return false, fmt.Errorf("hooks: existing zcode hooks.events is malformed, refusing to touch")
		}
		events = existing
	}
	hooks["enabled"] = true
	if err := upsertZCodeEvent(events, "PreToolUse", zcodeProcessEntry(buildZCodeDecisionScript(endpoint, tokenFile), true)); err != nil {
		return false, err
	}
	if err := upsertZCodeEvent(events, "UserPromptSubmit", zcodeProcessEntry(buildZCodePromptScript(endpoint, tokenFile), false)); err != nil {
		return false, err
	}
	hooks["events"] = events
	doc["hooks"] = hooks
	return writeDocOpt(configPath, doc, dryRun)
}

func UninstallZCode(configPath string) error {
	doc, err := loadDoc(configPath)
	if err != nil {
		return err
	}
	hooks, _ := doc["hooks"].(map[string]any)
	if hooks == nil {
		return nil
	}
	events, _ := hooks["events"].(map[string]any)
	if events == nil {
		return nil
	}
	removeZCodeEvent(events, "PreToolUse")
	removeZCodeEvent(events, "UserPromptSubmit")
	hooks["events"] = events
	return writeDoc(configPath, doc)
}

func zcodeStatus(configPath string) (bool, []string, error) {
	return fileAdapterStatus(configPath, func(doc map[string]any) bool {
		hooks, _ := doc["hooks"].(map[string]any)
		if hooks == nil {
			return false
		}
		if enabled, ok := hooks["enabled"].(bool); !ok || !enabled {
			return false
		}
		events, _ := hooks["events"].(map[string]any)
		if events == nil {
			return false
		}
		return zcodeEventInstalled(events, "PreToolUse") && zcodeEventInstalled(events, "UserPromptSubmit")
	})
}
