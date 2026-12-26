package hooksinstall

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func expandReasonixHookDir(raw, home string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	raw = os.ExpandEnv(raw)
	if raw == "~" {
		if home != "" {
			raw = home
		}
	} else if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		if home != "" {
			raw = filepath.Join(home, raw[2:])
		}
	}
	if !filepath.IsAbs(raw) {
		if abs, err := filepath.Abs(raw); err == nil {
			raw = abs
		}
	}
	return filepath.Clean(raw)
}

// reasonixHome resolves the Reasonix home directory: REASONIX_HOME wins after
// expansion/absolutization, else ~/.reasonix on Unix or %APPDATA%/reasonix on
// Windows (with a %USERPROFILE%/AppData/Roaming/reasonix fallback).
func reasonixHome(home string) string {
	if override := expandReasonixHookDir(os.Getenv("REASONIX_HOME"), home); override != "" {
		return override
	}
	if runtime.GOOS == "windows" {
		if dir := strings.TrimSpace(os.Getenv("APPDATA")); dir != "" {
			return filepath.Clean(filepath.Join(dir, "reasonix"))
		}
		base := strings.TrimSpace(home)
		if base == "" {
			base = strings.TrimSpace(os.Getenv("USERPROFILE"))
		}
		if base == "" {
			base, _ = os.UserHomeDir()
		}
		if base != "" {
			return filepath.Clean(filepath.Join(base, "AppData", "Roaming", "reasonix"))
		}
		if dir, err := os.UserConfigDir(); err == nil && dir != "" {
			return filepath.Clean(filepath.Join(dir, "reasonix"))
		}
		return ""
	}
	base := strings.TrimSpace(home)
	if base == "" {
		base = strings.TrimSpace(os.Getenv("HOME"))
	}
	if base == "" {
		base, _ = os.UserHomeDir()
	}
	if base != "" {
		return filepath.Clean(filepath.Join(base, ".reasonix"))
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Clean(filepath.Join(dir, "reasonix"))
	}
	return ""
}

func reasonixSettingsPath(home string) string {
	base := reasonixHome(home)
	if base == "" {
		return ""
	}
	return filepath.Join(base, "settings.json")
}

func buildReasonixDecisionCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `def _cmd(v):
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
try:
    d=json.load(sys.stdin)
    if not isinstance(d,dict):
        d={}
    ti=d.get("toolArgs")
    if ti is None:
        ti=d.get("tool_args")
    if ti is None:
        ti=d.get("tool_input")
    if ti is None:
        ti=d.get("toolInput")
    if isinstance(ti,str):
        try:
            ti=json.loads(ti)
        except Exception:
            ti={}
    if not isinstance(ti,dict):
        ti={}
    cmd=""
    for key in ("command","cmd","commandLine","command_line","shell_command"):
        if key in ti:
            cmd=_cmd(ti.get(key))
            if cmd:
                break
    target=""
    for key in ("path","file_path","filePath","absolute_path","notebook_path","target_file","source_path","destination_path"):
        v=ti.get(key)
        if isinstance(v,str) and v:
            target=v
            break
    if not target:
        for key in ("paths","file_paths","files"):
            v=ti.get(key)
            if isinstance(v,list):
                for item in v:
                    if isinstance(item,str) and item:
                        target=item
                        break
                if target:
                    break
    if not target:
        edits=ti.get("edits")
        if isinstance(edits,list):
            for item in edits:
                if isinstance(item,dict):
                    for key in ("path","file_path","filePath"):
                        v=item.get(key)
                        if isinstance(v,str) and v:
                            target=v
                            break
                    if target:
                        break
    tool=d.get("toolName") or d.get("tool_name") or ""
    if not isinstance(tool,str):
        tool=""
    body=json.dumps({"agentId":"reasonix:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec=="allow":
        sys.exit(0)
    reason="Aperture "+str(r.get("rule",""))
    if dec=="hold":
        reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
    sys.stderr.write(reason+"\n")
    sys.exit(2)
except SystemExit:
    raise
except Exception:
    sys.stderr.write("Aperture endpoint unreachable - fail closed\n")
    sys.exit(2)`
	return shellSafePython(source)
}

func buildReasonixPromptCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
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
            sys.stderr.write("Aperture: credential-shaped content in prompt ("+names+"). Remove the secret or vault it first: aperture-sensor secrets vault-push\n")
            sys.exit(2)
except SystemExit:
    raise
except Exception:
    pass`
	return shellSafePython(source)
}

func validateReasonixDoc(doc map[string]any) error {
	if doc == nil {
		return fmt.Errorf("hooks: existing Reasonix settings.json must contain a JSON object; refusing to touch")
	}
	rawHooks, exists := doc["hooks"]
	if !exists || rawHooks == nil {
		return nil
	}
	hooks, ok := rawHooks.(map[string]any)
	if !ok {
		return fmt.Errorf("hooks: existing Reasonix settings.json has a non-object hooks value; refusing to touch")
	}
	for _, event := range []string{"PreToolUse", "UserPromptSubmit"} {
		raw, exists := hooks[event]
		if !exists || raw == nil {
			continue
		}
		if _, ok := raw.([]any); !ok {
			return fmt.Errorf("hooks: existing Reasonix settings.json has a non-array %s value; refusing to touch", event)
		}
	}
	return nil
}

func readReasonixDoc(path string) (map[string]any, bool, error) {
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
		return nil, true, fmt.Errorf("hooks: existing Reasonix settings.json is malformed, refusing to touch")
	}
	if err := validateReasonixDoc(doc); err != nil {
		return nil, true, err
	}
	return doc, true, nil
}

func InstallReasonix(settingsPath, endpoint, tokenFile string) error {
	_, err := installReasonixOpt(settingsPath, endpoint, tokenFile, false)
	return err
}

func installReasonixOpt(settingsPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, _, err := readReasonixDoc(settingsPath)
	if err != nil {
		return false, err
	}
	upsertFlatHook(doc, "PreToolUse", map[string]any{
		"match":       "*",
		"command":     buildReasonixDecisionCommand(endpoint, tokenFile),
		"description": "Aperture pre-action decision gate",
		"timeout":     5000, // milliseconds (Reasonix convention; default for blocking events)
	})
	// UserPromptSubmit secret prevention fails open if the local endpoint is
	// unavailable by design; the script catches errors and exits 0.
	upsertFlatHook(doc, "UserPromptSubmit", map[string]any{
		"command":     buildReasonixPromptCommand(endpoint, tokenFile),
		"description": "Aperture prompt secret scan",
		"timeout":     5000,
	})
	return writeDocOpt(settingsPath, doc, dryRun)
}

func UninstallReasonix(settingsPath string) error {
	doc, exists, err := readReasonixDoc(settingsPath)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	removeFlatHook(doc, "PreToolUse")
	removeFlatHook(doc, "UserPromptSubmit")
	return writeDoc(settingsPath, doc)
}

func reasonixStatus(settingsPath string) (bool, []string, error) {
	doc, exists, err := readReasonixDoc(settingsPath)
	if err != nil {
		return false, []string{err.Error()}, nil
	}
	if !exists {
		return false, []string{"settings file does not exist"}, nil
	}
	pre := flatEventInstalled(doc, "PreToolUse")
	prompt := flatEventInstalled(doc, "UserPromptSubmit")
	if pre && prompt {
		return true, nil, nil
	}
	if pre != prompt {
		return false, []string{"Reasonix hooks are partially installed"}, nil
	}
	return false, nil, nil
}
