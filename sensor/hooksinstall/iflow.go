package hooksinstall

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	iflowPreToolScript = "aperture-decision-hook-pre-tool.py"
	iflowPromptScript  = "aperture-decision-hook-prompt.py"
)

func iflowScriptPath(configPath, name string) string {
	return filepath.Join(filepath.Dir(configPath), "hooks", name)
}

func iflowShellArg(path string) string {
	path = strings.ReplaceAll(path, `"`, `\"`)
	path = strings.ReplaceAll(path, `$`, `\$`)
	path = strings.ReplaceAll(path, "`", "\\`")
	return `"` + path + `"`
}

func buildIflowPreToolScript(endpoint, tokenFile string) string {
	endpointB64 := base64.StdEncoding.EncodeToString([]byte(endpoint + "/decide"))
	tokenB64 := base64.StdEncoding.EncodeToString([]byte(tokenFile))
	return "#!/usr/bin/env python3\n# " + marker + `
import base64,json,sys,urllib.request
ENDPOINT=base64.b64decode(` + pyString(endpointB64) + `).decode("utf-8","surrogateescape")
TOKEN_FILE=base64.b64decode(` + pyString(tokenB64) + `).decode("utf-8","surrogateescape")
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
def _deny(reason):
    print(json.dumps({"decision":"block","reason":reason,"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":reason}}))
try:
    d=json.load(sys.stdin)
    if not isinstance(d,dict):
        d={}
    ti=d.get("tool_input")
    if not isinstance(ti,dict):
        ti={}
    cmd=ti.get("command","")
    if isinstance(cmd,list):
        parts=[x if isinstance(x,str) else str(x) for x in cmd]
        if len(parts)>=3:
            found=False
            for i in range(1,len(parts)-1):
                p=parts[i].strip()
                if p.startswith("-") and "c" in p.lower():
                    cmd=" ".join(parts[i+1:])
                    found=True
                    break
            if not found:
                cmd=" ".join(parts)
        else:
            cmd=" ".join(parts)
    elif not isinstance(cmd,str):
        cmd=""
    if not cmd:
        v=ti.get("cmd")
        if isinstance(v,str):
            cmd=v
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
    body=json.dumps({"agentId":"iflow-cli:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
    req=urllib.request.Request(ENDPOINT,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec!="allow":
        reason="Aperture "+str(r.get("rule",""))
        if dec=="hold":
            reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
        _deny(reason)
except Exception:
    _deny("Aperture endpoint unreachable - fail closed")
`
}

func buildIflowPromptScript(endpoint, tokenFile string) string {
	endpointB64 := base64.StdEncoding.EncodeToString([]byte(endpoint + "/scan-prompt"))
	tokenB64 := base64.StdEncoding.EncodeToString([]byte(tokenFile))
	return "#!/usr/bin/env python3\n# " + marker + `
import base64,json,sys,urllib.request
ENDPOINT=base64.b64decode(` + pyString(endpointB64) + `).decode("utf-8","surrogateescape")
TOKEN_FILE=base64.b64decode(` + pyString(tokenB64) + `).decode("utf-8","surrogateescape")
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
try:
    d=json.load(sys.stdin)
    if not isinstance(d,dict):
        d={}
    prompt=d.get("prompt","")
    if not isinstance(prompt,str):
        prompt=""
    body=json.dumps({"prompt":prompt}).encode()
    req=urllib.request.Request(ENDPOINT,body,_headers())
    r=json.load(_open(req))
    if r.get("decision")=="hold":
        pats=",".join(str(x) for x in (r.get("patterns") or []))
        reason="Aperture: credential-shaped content in prompt ("+pats+"). Remove the secret or vault it first: aperture-sensor secrets vault-push"
        sys.stderr.write(reason+"\n")
        sys.exit(2)
except SystemExit:
    raise
except Exception:
    pass
`
}

func iflowValidateSettings(doc map[string]any) error {
	rawHooks, exists := doc["hooks"]
	if !exists {
		return nil
	}
	hooks, ok := rawHooks.(map[string]any)
	if !ok {
		return fmt.Errorf("hooks: existing iFlow settings.json hooks field must be an object; refusing to touch")
	}
	for event, rawGroups := range hooks {
		groups, ok := rawGroups.([]any)
		if !ok {
			return fmt.Errorf("hooks: existing iFlow settings.json event %q must be an array; refusing to touch", event)
		}
		for _, rawGroup := range groups {
			group, ok := rawGroup.(map[string]any)
			if !ok {
				return fmt.Errorf("hooks: existing iFlow settings.json event %q group must be an object; refusing to touch", event)
			}
			if _, ok := group["hooks"].([]any); !ok {
				return fmt.Errorf("hooks: existing iFlow settings.json event %q group must have a hooks array; refusing to touch", event)
			}
		}
	}
	return nil
}

func iflowEventHasMarker(doc map[string]any, event string) bool {
	hooks, _ := doc["hooks"].(map[string]any)
	groups, _ := hooks[event].([]any)
	for _, group := range groups {
		if containsMarkerValue(group) {
			return true
		}
	}
	return false
}

func readIflowConfig(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("hooks: existing %s is not a regular file; refusing to touch", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func parseIflowSettings(data []byte) (map[string]any, error) {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("hooks: existing iFlow settings.json is malformed, refusing to touch: %w", err)
	}
	if doc == nil {
		return nil, fmt.Errorf("hooks: existing iFlow settings.json must contain a JSON object; refusing to touch")
	}
	if err := iflowValidateSettings(doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func checkIflowScripts(scripts []string, configPath string) (map[string]bool, error) {
	existingScript := map[string]bool{}
	for _, name := range scripts {
		scriptPath := iflowScriptPath(configPath, name)
		info, err := os.Lstat(scriptPath)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("hooks: existing %s is not a regular file, refusing to overwrite", scriptPath)
		}
		data, err := os.ReadFile(scriptPath)
		if err != nil {
			return nil, err
		}
		if !containsMarker(string(data)) {
			return nil, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", scriptPath)
		}
		existingScript[scriptPath] = true
	}
	return existingScript, nil
}

func InstallIflow(configPath, endpoint, tokenFile string) error {
	_, err := installIflowOpt(configPath, endpoint, tokenFile, false)
	return err
}

func installIflowOpt(configPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	existing, exists, err := readIflowConfig(configPath)
	if err != nil {
		return false, err
	}
	doc := map[string]any{}
	if exists {
		doc, err = parseIflowSettings(existing)
		if err != nil {
			return false, err
		}
	}
	prePath := iflowScriptPath(configPath, iflowPreToolScript)
	promptPath := iflowScriptPath(configPath, iflowPromptScript)
	preCommand := "python3 " + iflowShellArg(prePath)
	promptCommand := "python3 " + iflowShellArg(promptPath)
	upsertHook(doc, "PreToolUse", map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": preCommand,
			"timeout": 10,
		}},
	})
	upsertHook(doc, "UserPromptSubmit", map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": promptCommand,
			"timeout": 10,
		}},
	})
	updatedConfig, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return false, err
	}
	updatedConfig = append(updatedConfig, '\n')

	scriptNames := []string{iflowPreToolScript, iflowPromptScript}
	existingScript, err := checkIflowScripts(scriptNames, configPath)
	if err != nil {
		return false, err
	}
	scripts := []struct {
		path    string
		content string
	}{
		{prePath, buildIflowPreToolScript(endpoint, tokenFile)},
		{promptPath, buildIflowPromptScript(endpoint, tokenFile)},
	}
	scriptChanged := false
	created := map[string]bool{}
	cleanupNew := func() {
		if dryRun {
			return
		}
		for path := range created {
			_ = os.Remove(path)
		}
		if len(created) > 0 {
			_ = os.Remove(filepath.Join(filepath.Dir(configPath), "hooks"))
		}
	}
	for _, script := range scripts {
		changed, err := writeRawOpt(script.path, []byte(script.content), dryRun)
		if err != nil {
			cleanupNew()
			return false, err
		}
		if changed {
			scriptChanged = true
			if !dryRun && !existingScript[script.path] {
				created[script.path] = true
			}
		}
	}
	configChanged, err := writeRawOpt(configPath, updatedConfig, dryRun)
	if err != nil {
		cleanupNew()
		return false, err
	}
	return scriptChanged || configChanged, nil
}

func UninstallIflow(configPath string) error {
	scripts := []string{iflowPreToolScript, iflowPromptScript}
	existingScript := map[string]bool{}
	for _, name := range scripts {
		scriptPath := iflowScriptPath(configPath, name)
		info, err := os.Lstat(scriptPath)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("hooks: %s is not a regular file, refusing to remove", scriptPath)
		}
		data, err := os.ReadFile(scriptPath)
		if err != nil {
			return err
		}
		if !containsMarker(string(data)) {
			return fmt.Errorf("hooks: %s is not Aperture-managed, refusing to remove", scriptPath)
		}
		existingScript[scriptPath] = true
	}
	existing, exists, err := readIflowConfig(configPath)
	if err != nil {
		return err
	}
	if exists {
		doc, err := parseIflowSettings(existing)
		if err != nil {
			return err
		}
		removeHook(doc, "PreToolUse")
		removeHook(doc, "UserPromptSubmit")
		updated, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return err
		}
		updated = append(updated, '\n')
		if _, err := writeRawOpt(configPath, updated, false); err != nil {
			return err
		}
	}
	for scriptPath := range existingScript {
		if err := os.Remove(scriptPath); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if len(existingScript) > 0 {
		_ = os.Remove(filepath.Join(filepath.Dir(configPath), "hooks"))
	}
	return nil
}

func iflowStatus(configPath string) (bool, []string, error) {
	data, exists, err := readIflowConfig(configPath)
	if err != nil {
		return false, nil, err
	}
	if !exists {
		return false, []string{"config file does not exist"}, nil
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		return false, []string{"settings.json is not valid JSON"}, nil
	}
	if err := iflowValidateSettings(doc); err != nil {
		return false, []string{err.Error()}, nil
	}
	hasPre := iflowEventHasMarker(doc, "PreToolUse")
	hasPrompt := iflowEventHasMarker(doc, "UserPromptSubmit")
	anyMarker := hasPre || hasPrompt
	var warnings []string
	if anyMarker {
		if !hasPre {
			warnings = append(warnings, "iFlow PreToolUse hook is missing")
		}
		if !hasPrompt {
			warnings = append(warnings, "iFlow UserPromptSubmit hook is missing")
		}
	}
	installed := hasPre && hasPrompt
	if installed || anyMarker {
		for _, name := range []string{iflowPreToolScript, iflowPromptScript} {
			scriptPath := iflowScriptPath(configPath, name)
			info, err := os.Lstat(scriptPath)
			if os.IsNotExist(err) {
				warnings = append(warnings, "iFlow hook script does not exist: "+scriptPath)
				continue
			}
			if err != nil {
				warnings = append(warnings, "iFlow hook script unreadable: "+err.Error())
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				warnings = append(warnings, "foreign iFlow hook script present; refusing to modify: "+scriptPath)
				continue
			}
			scriptData, readErr := os.ReadFile(scriptPath)
			if readErr != nil {
				warnings = append(warnings, "iFlow hook script unreadable: "+readErr.Error())
			} else if !containsMarker(string(scriptData)) {
				warnings = append(warnings, "foreign iFlow hook script present; refusing to modify: "+scriptPath)
			}
		}
	}
	return installed, warnings, nil
}
