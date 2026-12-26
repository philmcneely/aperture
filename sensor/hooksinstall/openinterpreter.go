package hooksinstall

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func openInterpreterHomeDir(home string) string {
	if configured := strings.TrimSpace(os.Getenv("INTERPRETER_HOME")); configured != "" {
		return filepath.Clean(configured)
	}
	return filepath.Join(home, ".openinterpreter")
}

func openInterpreterHooksPath(home string) string {
	return filepath.Join(openInterpreterHomeDir(home), "hooks.json")
}

func buildOpenInterpreterDecisionCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    if not isinstance(d,dict):
        d={}
    ti=d.get("tool_input")
    if isinstance(ti,str):
        try:
            ti=json.loads(ti)
        except Exception:
            ti={}
    if not isinstance(ti,dict):
        ti=d.get("toolInput") if isinstance(d.get("toolInput"),dict) else {}
    if not isinstance(ti,dict):
        ti={}
    def _cmd(v):
        if isinstance(v,str):
            return v
        if isinstance(v,list):
            parts=[x if isinstance(x,str) else str(x) for x in v]
            if len(parts)>=3:
                for i in range(1,len(parts)-1):
                    p=parts[i].strip()
                    if p.startswith("-") and "c" in p.lower():
                        return " ".join(parts[i+1:])
            return " ".join(parts)
        return ""
    cmd=""
    for key in ("command","cmd","commandLine","command_line","shell_command","argv"):
        if key in ti:
            cmd=_cmd(ti.get(key))
            if cmd:
                break
    target=""
    for key in ("file_path","filePath","absolute_path","path","notebook_path","target_file"):
        v=ti.get(key)
        if isinstance(v,str) and v:
            target=v
            break
    if not target:
        v=ti.get("paths")
        if isinstance(v,list):
            for item in v:
                if isinstance(item,str) and item:
                    target=item
                    break
    tool=d.get("tool_name") or ""
    if not isinstance(tool,str):
        tool=""
    body=json.dumps({"agentId":"open-interpreter:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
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

func validateOpenInterpreterDoc(doc map[string]any) error {
	if doc == nil {
		return fmt.Errorf("hooks: existing Open Interpreter hooks.json must contain a JSON object; refusing to touch")
	}
	rawHooks, exists := doc["hooks"]
	if !exists || rawHooks == nil {
		return nil
	}
	hooks, ok := rawHooks.(map[string]any)
	if !ok {
		return fmt.Errorf("hooks: existing Open Interpreter hooks.json has a non-object hooks value; refusing to touch")
	}
	for _, event := range []string{"PreToolUse", "UserPromptSubmit"} {
		raw, exists := hooks[event]
		if !exists || raw == nil {
			continue
		}
		if _, ok := raw.([]any); !ok {
			return fmt.Errorf("hooks: existing Open Interpreter hooks.json has a non-array %s value; refusing to touch", event)
		}
	}
	return nil
}

func readOpenInterpreterDoc(path string) (map[string]any, bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return map[string]any{}, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, true, fmt.Errorf("hooks: existing %s is not a regular file, refusing to touch", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, true, err
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		return nil, true, fmt.Errorf("hooks: existing Open Interpreter hooks.json is malformed, refusing to touch")
	}
	if err := validateOpenInterpreterDoc(doc); err != nil {
		return nil, true, err
	}
	return doc, true, nil
}

func InstallOpenInterpreter(hooksPath, endpoint, tokenFile string) error {
	_, err := installOpenInterpreterOpt(hooksPath, endpoint, tokenFile, false)
	return err
}

func installOpenInterpreterOpt(hooksPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, _, err := readOpenInterpreterDoc(hooksPath)
	if err != nil {
		return false, err
	}
	upsertHook(doc, "PreToolUse", map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"type":      "command",
			"command":   buildOpenInterpreterDecisionCommand(endpoint, tokenFile),
			"timeout":   10, // seconds (host convention)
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

func UninstallOpenInterpreter(hooksPath string) error {
	doc, exists, err := readOpenInterpreterDoc(hooksPath)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	removeHook(doc, "PreToolUse")
	removeHook(doc, "UserPromptSubmit")
	return writeDoc(hooksPath, doc)
}

func openInterpreterStatus(hooksPath string) (bool, []string, error) {
	doc, exists, err := readOpenInterpreterDoc(hooksPath)
	if err != nil {
		return false, []string{err.Error()}, nil
	}
	if !exists {
		return false, []string{"config file does not exist"}, nil
	}
	pre := nestedEventInstalled(doc, "PreToolUse")
	prompt := nestedEventInstalled(doc, "UserPromptSubmit")
	if pre && prompt {
		return true, nil, nil
	}
	if pre != prompt {
		return false, []string{"Open Interpreter hooks are partially installed"}, nil
	}
	return false, nil, nil
}
