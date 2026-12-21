package hooksinstall

import (
	"fmt"
	"os"
	"strings"
)

// containsMarkerValue recursively detects an Aperture-owned hook entry in a
// flat adapter config without touching foreign entries.
func containsMarkerValue(v any) bool {
	switch x := v.(type) {
	case string:
		return containsMarker(x)
	case map[string]any:
		for _, child := range x {
			if containsMarkerValue(child) {
				return true
			}
		}
	case []any:
		for _, child := range x {
			if containsMarkerValue(child) {
				return true
			}
		}
	}
	return false
}

func upsertFlatHook(doc map[string]any, event string, entry map[string]any) {
	hooks, _ := doc["hooks"].(map[string]any)
	if hooks == nil {
		hooks = map[string]any{}
	}
	pre, _ := hooks[event].([]any)
	kept := make([]any, 0, len(pre)+1)
	for _, e := range pre {
		if containsMarkerValue(e) {
			continue
		}
		kept = append(kept, e)
	}
	hooks[event] = append(kept, entry)
	doc["hooks"] = hooks
}

func removeFlatHook(doc map[string]any, event string) {
	hooks, _ := doc["hooks"].(map[string]any)
	if hooks == nil {
		return
	}
	pre, _ := hooks[event].([]any)
	kept := make([]any, 0, len(pre))
	for _, e := range pre {
		if !containsMarkerValue(e) {
			kept = append(kept, e)
		}
	}
	hooks[event] = kept
}

func flatEventInstalled(doc map[string]any, event string) bool {
	hooks, _ := doc["hooks"].(map[string]any)
	entries, _ := hooks[event].([]any)
	for _, e := range entries {
		if containsMarkerValue(e) {
			return true
		}
	}
	return false
}

func nestedEventInstalled(doc map[string]any, event string) bool {
	hooks, _ := doc["hooks"].(map[string]any)
	entries, _ := hooks[event].([]any)
	for _, e := range entries {
		if containsMarkerValue(e) {
			return true
		}
	}
	return false
}

// ── Cursor ───────────────────────────────────────────────────────────

func buildCursorCommand(endpoint, tokenFile, event string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `EVENT=` + pyEncodedString(event) + `
try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") if isinstance(d.get("tool_input"),dict) else {}
    if not ti and isinstance(d.get("toolArgs"),dict):
        ti=d.get("toolArgs")
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    tool=d.get("tool_name") or ("Read" if EVENT=="beforeReadFile" else "")
    body=json.dumps({"agentId":"cursor:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":ti.get("file_path","") if isinstance(ti,dict) else ""}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec=="allow":
        print(json.dumps({}))
    else:
        reason="Aperture "+r.get("rule","")
        if dec=="hold":
            reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
        print(json.dumps({"permission":"deny","userMessage":reason}))
except Exception:
    print(json.dumps({"permission":"deny","userMessage":"Aperture endpoint unreachable - fail closed"}))
    sys.exit(2)'`
}

// buildCursorPromptCommand renders the beforeSubmitPrompt hook: scan the
// prompt at the loopback endpoint and block submission with continue:false
// when secret-shaped content is present. Fails open on endpoint outage.
func buildCursorPromptCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    body=json.dumps({"prompt":d.get("prompt","")}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
    r=json.load(_open(req))
    if r.get("decision")=="hold":
        pats=",".join(r.get("patterns",[]))
        msg="Aperture: credential-shaped content in prompt ("+pats+"). Remove the secret or vault it first: aperture-sensor secrets vault-push"
        print(json.dumps({"continue":False,"user_message":msg}))
    else:
        print(json.dumps({"continue":True}))
except Exception:
    print(json.dumps({"continue":True}))'`
}

func InstallCursor(hooksPath, endpoint, tokenFile string) error {
	_, err := installCursorOpt(hooksPath, endpoint, tokenFile, false)
	return err
}

func installCursorOpt(hooksPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return false, err
	}
	if _, ok := doc["version"]; !ok {
		doc["version"] = 1
	}
	for _, event := range []string{"preToolUse", "beforeReadFile"} {
		upsertFlatHook(doc, event, map[string]any{
			"command": buildCursorCommand(endpoint, tokenFile, event),
		})
	}
	// beforeSubmitPrompt is Cursor's prompt-submission hook; fail open on
	// endpoint outage by design.
	upsertFlatHook(doc, "beforeSubmitPrompt", map[string]any{
		"command": buildCursorPromptCommand(endpoint, tokenFile),
	})
	return writeDocOpt(hooksPath, doc, dryRun)
}

func UninstallCursor(hooksPath string) error {
	if _, err := os.Stat(hooksPath); os.IsNotExist(err) {
		return nil
	}
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return err
	}
	removeFlatHook(doc, "preToolUse")
	removeFlatHook(doc, "beforeReadFile")
	removeFlatHook(doc, "beforeSubmitPrompt")
	return writeDoc(hooksPath, doc)
}

// ── Copilot CLI / shared VS Code Copilot hooks ───────────────────────

func buildCopilotCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("toolArgs") if d.get("toolArgs") is not None else d.get("tool_input")
    if isinstance(ti,str):
        try: ti=json.loads(ti)
        except Exception: ti={}
    if not isinstance(ti,dict): ti={}
    cmd=ti.get("command","")
    tool=d.get("toolName") or d.get("tool_name") or ""
    body=json.dumps({"agentId":"copilot:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec=="allow":
        sys.exit(0)
    reason="Aperture "+r.get("rule","")
    if dec=="hold":
        reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
    sys.stderr.write(reason+"\n")
    sys.exit(2)
except SystemExit:
    raise
except Exception:
    sys.stderr.write("Aperture endpoint unreachable - fail closed\n")
    sys.exit(2)'`
}

func InstallCopilot(hooksPath, endpoint, tokenFile string) error {
	_, err := installCopilotOpt(hooksPath, endpoint, tokenFile, false)
	return err
}

func installCopilotOpt(hooksPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return false, err
	}
	if _, ok := doc["version"]; !ok {
		doc["version"] = 1
	}
	command := buildCopilotCommand(endpoint, tokenFile)
	upsertFlatHook(doc, "preToolUse", map[string]any{
		"type":       "command",
		"bash":       command,
		"powershell": command,
		"timeoutSec": 10,
	})
	return writeDocOpt(hooksPath, doc, dryRun)
}

func UninstallCopilot(hooksPath string) error {
	if _, err := os.Stat(hooksPath); os.IsNotExist(err) {
		return nil
	}
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return err
	}
	removeFlatHook(doc, "preToolUse")
	return writeDoc(hooksPath, doc)
}

// ── Windsurf / Cascade ──────────────────────────────────────────────

var windsurfEvents = []string{"pre_user_prompt", "pre_read_code", "pre_write_code", "pre_run_command", "pre_mcp_tool_use"}

func buildWindsurfCommand(endpoint, tokenFile, event string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `EVENT=` + pyEncodedString(event) + `
try:
    d=json.load(sys.stdin)
    ti=d.get("tool_info") if isinstance(d.get("tool_info"),dict) else (d.get("tool_input") if isinstance(d.get("tool_input"),dict) else {})
    cmd=ti.get("command","") or d.get("command","")
    tool=d.get("tool_name") or {"pre_read_code":"Read","pre_write_code":"Write","pre_run_command":"Bash","pre_mcp_tool_use":"mcp"}.get(EVENT,"")
    body=json.dumps({"agentId":"windsurf:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec=="allow":
        sys.exit(0)
    reason="Aperture "+r.get("rule","")
    if dec=="hold":
        reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
    sys.stderr.write(reason+"\n")
    sys.exit(2)
except SystemExit:
    raise
except Exception:
    sys.stderr.write("Aperture endpoint unreachable - fail closed\n")
    sys.exit(2)'`
}

// buildWindsurfPromptCommand renders the pre_user_prompt hook: scan the
// prompt at the loopback endpoint; exit 2 with the reason on stderr when
// secret-shaped content is present. Fails open on endpoint outage.
func buildWindsurfPromptCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_info") if isinstance(d.get("tool_info"),dict) else {}
    prompt=ti.get("user_prompt","") or d.get("user_prompt","")
    body=json.dumps({"prompt":prompt}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
    r=json.load(_open(req))
    if r.get("decision")=="hold":
        pats=",".join(r.get("patterns",[]))
        sys.stderr.write("Aperture: credential-shaped content in prompt ("+pats+"). Remove the secret or vault it first: aperture-sensor secrets vault-push\n")
        sys.exit(2)
except SystemExit:
    raise
except Exception:
    pass'`
}

func InstallWindsurf(hooksPath, endpoint, tokenFile string) error {
	_, err := installWindsurfOpt(hooksPath, endpoint, tokenFile, false)
	return err
}

func installWindsurfOpt(hooksPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return false, err
	}
	for _, event := range windsurfEvents {
		if event == "pre_user_prompt" {
			upsertFlatHook(doc, event, map[string]any{
				"command": buildWindsurfPromptCommand(endpoint, tokenFile),
			})
			continue
		}
		upsertFlatHook(doc, event, map[string]any{
			"command":     buildWindsurfCommand(endpoint, tokenFile, event),
			"show_output": false,
		})
	}
	return writeDocOpt(hooksPath, doc, dryRun)
}

func UninstallWindsurf(hooksPath string) error {
	if _, err := os.Stat(hooksPath); os.IsNotExist(err) {
		return nil
	}
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return err
	}
	for _, event := range windsurfEvents {
		removeFlatHook(doc, event)
	}
	return writeDoc(hooksPath, doc)
}

// ── Qwen Code ────────────────────────────────────────────────────────

func buildQwenCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") or {}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    body=json.dumps({"agentId":"qwen-code:default","toolName":d.get("tool_name",""),"toolClass":"","riskSignals":[],"command":cmd}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec=="allow":
        sys.exit(0)
    reason="Aperture "+r.get("rule","")
    if dec=="hold":
        reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
    sys.stderr.write(reason+"\n")
    sys.exit(2)
except SystemExit:
    raise
except Exception:
    sys.stderr.write("Aperture endpoint unreachable - fail closed\n")
    sys.exit(2)'`
}

func InstallQwen(settingsPath, endpoint, tokenFile string) error {
	_, err := installQwenOpt(settingsPath, endpoint, tokenFile, false)
	return err
}

func installQwenOpt(settingsPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(settingsPath)
	if err != nil {
		return false, err
	}
	upsertHook(doc, "PreToolUse", map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"name":    "aperture-decision",
			"type":    "command",
			"command": buildQwenCommand(endpoint, tokenFile),
			"timeout": 10000,
		}},
	})
	// UserPromptSubmit secret prevention fails open if the local endpoint is
	// unavailable by design.
	upsertHook(doc, "UserPromptSubmit", map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"name":    "aperture-prompt-secret",
			"type":    "command",
			"command": buildPromptCommand(endpoint, tokenFile),
			"timeout": 10000,
		}},
	})
	return writeDocOpt(settingsPath, doc, dryRun)
}

func UninstallQwen(settingsPath string) error {
	if _, err := os.Stat(settingsPath); os.IsNotExist(err) {
		return nil
	}
	doc, err := loadDoc(settingsPath)
	if err != nil {
		return err
	}
	removeHook(doc, "PreToolUse")
	removeHook(doc, "UserPromptSubmit")
	return writeDoc(settingsPath, doc)
}

func fileAdapterStatus(path string, check func(map[string]any) bool) (bool, []string, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return false, []string{"config file does not exist"}, nil
	}
	doc, err := loadDoc(path)
	if err != nil {
		return false, nil, err
	}
	return check(doc), nil, nil
}

func ensureAbsoluteEndpoint(endpoint string) error {
	if !strings.HasPrefix(endpoint, "http://127.0.0.1:") && !strings.HasPrefix(endpoint, "http://localhost:") && !strings.HasPrefix(endpoint, "http://[::1]:") {
		return fmt.Errorf("enforcement endpoint must be loopback http (got %q)", endpoint)
	}
	return nil
}
