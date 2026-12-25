package hooksinstall

import (
	"os"
	"path/filepath"
	"strings"
)

func traeExpandHome(home, path string) string {
	path = strings.TrimSpace(path)
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		return filepath.Join(home, path[2:])
	}
	return path
}

// traeCLIConfigFile resolves Trae CLI's Codex-format hooks.json:
// TRAECLI_HOME overrides the cli directory directly, TRAE_HOME relocates the
// whole Trae home (cli/ beneath it), and the default is ~/.trae/cli.
func traeCLIConfigFile(home string) string {
	if configured := strings.TrimSpace(os.Getenv("TRAECLI_HOME")); configured != "" {
		return filepath.Join(filepath.Clean(traeExpandHome(home, configured)), "hooks.json")
	}
	if configured := strings.TrimSpace(os.Getenv("TRAE_HOME")); configured != "" {
		return filepath.Join(filepath.Clean(traeExpandHome(home, configured)), "cli", "hooks.json")
	}
	return filepath.Join(home, ".trae", "cli", "hooks.json")
}

func buildTraeDecisionCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") if isinstance(d.get("tool_input"),dict) else {}
    if not ti and isinstance(d.get("toolInput"),dict):
        ti=d.get("toolInput")
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    if isinstance(cmd,list):
        parts=[x if isinstance(x,str) else str(x) for x in cmd]
        cmd=" ".join(parts)
    elif not isinstance(cmd,str):
        cmd=""
    target=""
    if isinstance(ti,dict):
        for key in ("path","file_path","filePath"):
            v=ti.get(key)
            if isinstance(v,str) and v:
                target=v
                break
    body=json.dumps({"agentId":"trae:default","toolName":d.get("tool_name",""),"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec=="allow":
        print(json.dumps({}))
    else:
        reason="Aperture "+str(r.get("rule",""))
        if dec=="hold":
            reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
        print(json.dumps({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":reason}}))
except Exception:
    sys.stderr.write("Aperture endpoint unreachable - fail closed")
    sys.exit(2)'`
}

func InstallTrae(hooksPath, endpoint, tokenFile string) error {
	_, err := installTraeOpt(hooksPath, endpoint, tokenFile, false)
	return err
}

func installTraeOpt(hooksPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return false, err
	}
	upsertHook(doc, "PreToolUse", map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"type":      "command",
			"command":   buildTraeDecisionCommand(endpoint, tokenFile),
			"timeout":   10,
			"onFailure": "block",
		}},
	})
	upsertHook(doc, "UserPromptSubmit", map[string]any{
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": buildPromptCommand(endpoint, tokenFile),
			"timeout": 10,
		}},
	})
	return writeDocOpt(hooksPath, doc, dryRun)
}

func UninstallTrae(hooksPath string) error {
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return err
	}
	removeHook(doc, "PreToolUse")
	removeHook(doc, "UserPromptSubmit")
	return writeDoc(hooksPath, doc)
}

func traeStatus(hooksPath string) (bool, []string, error) {
	return fileAdapterStatus(hooksPath, func(doc map[string]any) bool {
		return nestedEventInstalled(doc, "PreToolUse") && nestedEventInstalled(doc, "UserPromptSubmit")
	})
}
