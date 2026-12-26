package hooksinstall

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func lettaConfigDir(home string) string {
	if configured := strings.TrimSpace(os.Getenv("LETTA_CONFIG_DIR")); configured != "" && filepath.IsAbs(configured) {
		return filepath.Clean(configured)
	}
	return filepath.Join(home, ".letta")
}

func lettaSettingsPath(home string) string {
	return filepath.Join(lettaConfigDir(home), "settings.json")
}

func buildLettaDecisionCommand(endpoint, tokenFile string) string {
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
    for key in ("command","cmd","commandLine","command_line","shell_command"):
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
        for key in ("file_paths","paths"):
            v=ti.get(key)
            if isinstance(v,list):
                for item in v:
                    if isinstance(item,str) and item:
                        target=item
                        break
                if target:
                    break
    if not target:
        for key in ("input","patch","patch_text"):
            v=ti.get(key)
            if isinstance(v,str):
                for line in v.splitlines():
                    for prefix in ("*** Add File: ","*** Update File: ","*** Delete File: ","*** Move to: "):
                        if line.startswith(prefix):
                            p=line[len(prefix):].strip()
                            if p:
                                target=p
                                break
                    if target:
                        break
                if target:
                    break
    tool=d.get("tool_name") or d.get("toolName") or ""
    if not isinstance(tool,str):
        tool=""
    body=json.dumps({"agentId":"letta-code:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec=="allow":
        sys.exit(0)
    reason="Aperture "+str(r.get("rule",""))
    if dec=="hold":
        reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
    sys.stderr.write(reason)
    sys.exit(2)
except Exception:
    sys.stderr.write("Aperture endpoint unreachable - fail closed")
    sys.exit(2)'`
}

func buildLettaPromptCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    if not isinstance(d,dict):
        d={}
    prompt=d.get("prompt","")
    if not isinstance(prompt,str):
        prompt=""
    if prompt:
        body=json.dumps({"prompt":prompt}).encode()
        req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
        r=json.load(_open(req))
        if r.get("decision")=="hold":
            pats=r.get("patterns")
            if not isinstance(pats,list):
                pats=[]
            names=",".join(str(x) for x in pats[:5])
            sys.stderr.write("Aperture: credential-shaped content in prompt ("+names+"). Remove the secret or vault it first: aperture-sensor secrets vault-push")
            sys.exit(2)
except Exception:
    pass'`
}

func validateLettaDoc(doc map[string]any) error {
	if doc == nil {
		return fmt.Errorf("hooks: existing Letta settings.json must contain a JSON object; refusing to touch")
	}
	rawHooks, exists := doc["hooks"]
	if !exists || rawHooks == nil {
		return nil
	}
	hooks, ok := rawHooks.(map[string]any)
	if !ok {
		return fmt.Errorf("hooks: existing Letta settings.json has a non-object hooks value; refusing to touch")
	}
	for _, event := range []string{"PreToolUse", "UserPromptSubmit"} {
		raw, exists := hooks[event]
		if !exists || raw == nil {
			continue
		}
		if _, ok := raw.([]any); !ok {
			return fmt.Errorf("hooks: existing Letta settings.json has a non-array %s value; refusing to touch", event)
		}
	}
	return nil
}

func readLettaDoc(path string) (map[string]any, bool, error) {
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
		return nil, true, fmt.Errorf("hooks: existing Letta settings.json is malformed, refusing to touch")
	}
	if err := validateLettaDoc(doc); err != nil {
		return nil, true, err
	}
	return doc, true, nil
}

func InstallLetta(settingsPath, endpoint, tokenFile string) error {
	_, err := installLettaOpt(settingsPath, endpoint, tokenFile, false)
	return err
}

func installLettaOpt(settingsPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, _, err := readLettaDoc(settingsPath)
	if err != nil {
		return false, err
	}
	upsertHook(doc, "PreToolUse", map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": buildLettaDecisionCommand(endpoint, tokenFile),
			"timeout": 10000, // milliseconds (Letta convention)
			"quiet":   true,
		}},
	})
	// UserPromptSubmit secret prevention fails open if the local endpoint is
	// unavailable by design; the script catches errors and exits 0.
	upsertHook(doc, "UserPromptSubmit", map[string]any{
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": buildLettaPromptCommand(endpoint, tokenFile),
			"timeout": 10000,
			"quiet":   true,
		}},
	})
	return writeDocOpt(settingsPath, doc, dryRun)
}

func UninstallLetta(settingsPath string) error {
	doc, exists, err := readLettaDoc(settingsPath)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	removeHook(doc, "PreToolUse")
	removeHook(doc, "UserPromptSubmit")
	return writeDoc(settingsPath, doc)
}

func lettaStatus(settingsPath string) (bool, []string, error) {
	doc, exists, err := readLettaDoc(settingsPath)
	if err != nil {
		return false, []string{err.Error()}, nil
	}
	if !exists {
		return false, []string{"settings file does not exist"}, nil
	}
	var warnings []string
	if hooks, ok := doc["hooks"].(map[string]any); ok {
		if disabled, ok := hooks["disabled"].(bool); ok && disabled {
			warnings = append(warnings, "hooks.disabled is true in Letta settings; Aperture hooks will not run")
		}
	}
	pre := nestedEventInstalled(doc, "PreToolUse")
	prompt := nestedEventInstalled(doc, "UserPromptSubmit")
	if pre && prompt {
		return true, warnings, nil
	}
	if pre != prompt {
		return false, append(warnings, "Letta hooks are partially installed"), nil
	}
	return false, warnings, nil
}
