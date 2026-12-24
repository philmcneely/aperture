package hooksinstall

import (
	"os"
	"path/filepath"
	"strings"
)

func codebuddyConfigDir(home string) string {
	if configured := strings.TrimSpace(os.Getenv("CODEBUDDY_CONFIG_DIR")); configured != "" {
		if strings.HasPrefix(configured, "~/") {
			configured = filepath.Join(home, configured[2:])
		}
		return filepath.Clean(configured)
	}
	return filepath.Join(home, ".codebuddy")
}

func buildCodeBuddyDecisionCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") if isinstance(d.get("tool_input"),dict) else {}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    target=""
    if isinstance(ti,dict):
        for key in ("file_path","filePath","path"):
            v=ti.get(key)
            if isinstance(v,str) and v:
                target=v
                break
    tool=d.get("tool_name") or ""
    body=json.dumps({"agentId":"codebuddy:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec!="allow":
        reason="Aperture "+str(r.get("rule",""))
        if dec=="hold":
            reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
        print(json.dumps({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":reason}}))
except Exception:
    print(json.dumps({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Aperture endpoint unreachable - fail closed"}}))'`
}

func buildCodeBuddyPromptCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    prompt=d.get("prompt","")
    if not isinstance(prompt,str): prompt=""
    body=json.dumps({"prompt":prompt}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
    r=json.load(_open(req))
    if r.get("decision")=="hold":
        pats=",".join(r.get("patterns",[]))
        reason="Aperture: credential-shaped content in prompt ("+pats+"). Remove the secret or vault it first: aperture-sensor secrets vault-push"
        print(json.dumps({"continue":False,"stopReason":reason,"reason":reason}))
except Exception:
    pass'`
}

func InstallCodeBuddy(settingsPath, endpoint, tokenFile string) error {
	_, err := installCodeBuddyOpt(settingsPath, endpoint, tokenFile, false)
	return err
}

func installCodeBuddyOpt(settingsPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(settingsPath)
	if err != nil {
		return false, err
	}
	upsertHook(doc, "PreToolUse", map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": buildCodeBuddyDecisionCommand(endpoint, tokenFile),
			"timeout": 10,
		}},
	})
	upsertHook(doc, "UserPromptSubmit", map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": buildCodeBuddyPromptCommand(endpoint, tokenFile),
			"timeout": 10,
		}},
	})
	return writeDocOpt(settingsPath, doc, dryRun)
}

func UninstallCodeBuddy(settingsPath string) error {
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

func codebuddyStatus(settingsPath string) (bool, []string, error) {
	return fileAdapterStatus(settingsPath, func(doc map[string]any) bool {
		return nestedEventInstalled(doc, "PreToolUse") && nestedEventInstalled(doc, "UserPromptSubmit")
	})
}
