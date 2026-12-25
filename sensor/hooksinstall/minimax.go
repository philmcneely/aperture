package hooksinstall

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	minimaxPreToolScript = "aperture-decision-hook-pre-tool.py"
	minimaxPromptScript  = "aperture-decision-hook-prompt.py"
)

var (
	minimaxProfileRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	minimaxReservedRe = regexp.MustCompile(`(?i)^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$`)
)

func minimaxExpandHome(home, path string) string {
	path = strings.TrimSpace(path)
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		return filepath.Join(home, path[2:])
	}
	return path
}

func minimaxProfileSuffix(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", true
	}
	if !minimaxProfileRe.MatchString(raw) || strings.Contains(raw, "..") || strings.HasSuffix(raw, ".") || minimaxReservedRe.MatchString(raw) {
		return "", false
	}
	if raw == "default" {
		return "", true
	}
	return raw, true
}

func minimaxDataDir(home string) string {
	if configured := strings.TrimSpace(os.Getenv("MINIMAX_DATA_DIR")); configured != "" {
		return filepath.Clean(minimaxExpandHome(home, configured))
	}
	if configured := strings.TrimSpace(os.Getenv("MAVIS_DATA_DIR")); configured != "" {
		return filepath.Clean(minimaxExpandHome(home, configured))
	}
	if configured := strings.TrimSpace(os.Getenv("MINIMAX_PROFILE")); configured != "" {
		if suffix, ok := minimaxProfileSuffix(configured); ok {
			if suffix == "" {
				return filepath.Join(home, ".minimax")
			}
			return filepath.Join(home, ".minimax-"+suffix)
		}
	}
	return filepath.Join(home, ".minimax")
}

func minimaxConfigFile(home string) string {
	return filepath.Join(minimaxDataDir(home), "hooks.json")
}

func minimaxScriptPath(configPath, name string) string {
	return filepath.Join(filepath.Dir(configPath), "hooks", name)
}

func minimaxShellArg(path string) string {
	path = strings.ReplaceAll(path, `"`, `\"`)
	path = strings.ReplaceAll(path, `$`, `\$`)
	path = strings.ReplaceAll(path, "`", "\\`")
	return `"` + path + `"`
}

func buildMinimaxPreToolScript(endpoint, tokenFile string) string {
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
    print(json.dumps({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":reason}}))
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
    target=""
    for key in ("file_path","filePath","path","notebook_path"):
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
    body=json.dumps({"agentId":"minimax-code:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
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

func buildMinimaxPromptScript(endpoint, tokenFile string) string {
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
        print(json.dumps({"decision":"block","reason":reason}))
except Exception:
    pass
`
}

func minimaxValidateDoc(doc map[string]any) error {
	if enabled, exists := doc["enabled"]; exists {
		if _, ok := enabled.(bool); !ok {
			return fmt.Errorf("hooks: existing MiniMax hooks.json enabled field must be a boolean; refusing to touch")
		}
	}
	rawHooks, exists := doc["hooks"]
	if !exists {
		return nil
	}
	hooks, ok := rawHooks.(map[string]any)
	if !ok {
		return fmt.Errorf("hooks: existing MiniMax hooks.json hooks field must be an object; refusing to touch")
	}
	for event, rawGroups := range hooks {
		groups, ok := rawGroups.([]any)
		if !ok {
			return fmt.Errorf("hooks: existing MiniMax hooks.json event %q must be an array; refusing to touch", event)
		}
		for _, rawGroup := range groups {
			group, ok := rawGroup.(map[string]any)
			if !ok {
				return fmt.Errorf("hooks: existing MiniMax hooks.json event %q group must be an object; refusing to touch", event)
			}
			if _, ok := group["hooks"].([]any); !ok {
				return fmt.Errorf("hooks: existing MiniMax hooks.json event %q group must have a hooks array; refusing to touch", event)
			}
		}
	}
	return nil
}

func minimaxHasForeignHooks(doc map[string]any) bool {
	hooks, _ := doc["hooks"].(map[string]any)
	for _, rawGroups := range hooks {
		groups, _ := rawGroups.([]any)
		for _, rawGroup := range groups {
			group, _ := rawGroup.(map[string]any)
			inner, _ := group["hooks"].([]any)
			for _, rawHandler := range inner {
				if !containsMarkerValue(rawHandler) {
					return true
				}
			}
		}
	}
	return false
}

func minimaxEventHasMarker(doc map[string]any, event string) bool {
	hooks, _ := doc["hooks"].(map[string]any)
	rawGroups, _ := hooks[event].([]any)
	for _, rawGroup := range rawGroups {
		if containsMarkerValue(rawGroup) {
			return true
		}
	}
	return false
}

// minimaxFilterGroups removes only Aperture-managed handlers, preserving
// foreign handlers and group fields even when a foreign hook shares a group.
func minimaxFilterGroups(rawGroups any) []any {
	groups, _ := rawGroups.([]any)
	keptGroups := make([]any, 0, len(groups))
	for _, rawGroup := range groups {
		group, ok := rawGroup.(map[string]any)
		if !ok {
			continue
		}
		inner, _ := group["hooks"].([]any)
		kept := make([]any, 0, len(inner))
		for _, rawHandler := range inner {
			if containsMarkerValue(rawHandler) {
				continue
			}
			kept = append(kept, rawHandler)
		}
		if len(kept) == 0 {
			continue
		}
		updated := make(map[string]any, len(group))
		for key, value := range group {
			updated[key] = value
		}
		updated["hooks"] = kept
		keptGroups = append(keptGroups, updated)
	}
	return keptGroups
}

func minimaxUpsertEvent(doc map[string]any, event string, entry map[string]any) {
	hooks, _ := doc["hooks"].(map[string]any)
	if hooks == nil {
		hooks = map[string]any{}
	}
	kept := minimaxFilterGroups(hooks[event])
	kept = append(kept, entry)
	hooks[event] = kept
	doc["hooks"] = hooks
}

func minimaxRemoveEvent(doc map[string]any, event string) {
	hooks, _ := doc["hooks"].(map[string]any)
	if hooks == nil {
		return
	}
	kept := minimaxFilterGroups(hooks[event])
	if len(kept) == 0 {
		delete(hooks, event)
		return
	}
	hooks[event] = kept
}

func readMinimaxConfig(path string) ([]byte, bool, error) {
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

func InstallMinimax(configPath, endpoint, tokenFile string) error {
	_, err := installMinimaxOpt(configPath, endpoint, tokenFile, false)
	return err
}

func installMinimaxOpt(configPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	existing, exists, err := readMinimaxConfig(configPath)
	if err != nil {
		return false, err
	}
	doc := map[string]any{}
	if exists {
		if err := json.Unmarshal(existing, &doc); err != nil {
			return false, fmt.Errorf("hooks: existing MiniMax hooks.json is malformed, refusing to touch: %w", err)
		}
		if doc == nil {
			return false, fmt.Errorf("hooks: existing MiniMax hooks.json must contain a JSON object; refusing to touch")
		}
	}
	if doc == nil {
		doc = map[string]any{}
	}
	if err := minimaxValidateDoc(doc); err != nil {
		return false, err
	}
	enabled, hasEnabled := doc["enabled"].(bool)
	if !hasEnabled || !enabled {
		if minimaxHasForeignHooks(doc) {
			return false, fmt.Errorf("hooks: MiniMax hook scope is disabled; enable hooks in MiniMax Code (/hooks) before installing so foreign hooks are not activated")
		}
		doc["enabled"] = true
	}
	prePath := minimaxScriptPath(configPath, minimaxPreToolScript)
	promptPath := minimaxScriptPath(configPath, minimaxPromptScript)
	preCommand := "python3 " + minimaxShellArg(prePath)
	promptCommand := "python3 " + minimaxShellArg(promptPath)
	minimaxUpsertEvent(doc, "PreToolUse", map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"type":    "command",
			"name":    "aperture-policy-pre-tool",
			"command": preCommand,
			"timeout": 10,
		}},
	})
	minimaxUpsertEvent(doc, "UserPromptSubmit", map[string]any{
		"hooks": []any{map[string]any{
			"type":    "command",
			"name":    "aperture-policy-prompt",
			"command": promptCommand,
			"timeout": 10,
		}},
	})
	updatedConfig, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return false, err
	}
	updatedConfig = append(updatedConfig, '\n')

	scripts := []struct {
		path    string
		content string
	}{
		{prePath, buildMinimaxPreToolScript(endpoint, tokenFile)},
		{promptPath, buildMinimaxPromptScript(endpoint, tokenFile)},
	}
	existingScript := map[string]bool{}
	for _, script := range scripts {
		info, err := os.Lstat(script.path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return false, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return false, fmt.Errorf("hooks: existing %s is not a regular file, refusing to overwrite", script.path)
		}
		data, err := os.ReadFile(script.path)
		if err != nil {
			return false, err
		}
		if !containsMarker(string(data)) {
			return false, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", script.path)
		}
		existingScript[script.path] = true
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

func UninstallMinimax(configPath string) error {
	scripts := []string{
		minimaxScriptPath(configPath, minimaxPreToolScript),
		minimaxScriptPath(configPath, minimaxPromptScript),
	}
	existingScript := map[string]bool{}
	for _, scriptPath := range scripts {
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
	existing, exists, err := readMinimaxConfig(configPath)
	if err != nil {
		return err
	}
	if exists {
		var doc map[string]any
		if err := json.Unmarshal(existing, &doc); err != nil {
			return fmt.Errorf("hooks: existing MiniMax hooks.json is malformed, refusing to touch: %w", err)
		}
		if doc == nil {
			return fmt.Errorf("hooks: existing MiniMax hooks.json must contain a JSON object; refusing to touch")
		}
		if err := minimaxValidateDoc(doc); err != nil {
			return err
		}
		minimaxRemoveEvent(doc, "PreToolUse")
		minimaxRemoveEvent(doc, "UserPromptSubmit")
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

func minimaxStatus(configPath string) (bool, []string, error) {
	data, exists, err := readMinimaxConfig(configPath)
	if err != nil {
		return false, nil, err
	}
	if !exists {
		return false, []string{"config file does not exist"}, nil
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		return false, []string{"hooks.json is not valid JSON"}, nil
	}
	if err := minimaxValidateDoc(doc); err != nil {
		return false, []string{err.Error()}, nil
	}
	enabled, _ := doc["enabled"].(bool)
	hasPre := minimaxEventHasMarker(doc, "PreToolUse")
	hasPrompt := minimaxEventHasMarker(doc, "UserPromptSubmit")
	anyMarker := hasPre || hasPrompt
	var warnings []string
	if !enabled && anyMarker {
		warnings = append(warnings, "MiniMax hook scope is disabled (enabled is not true)")
	}
	if anyMarker {
		if !hasPre {
			warnings = append(warnings, "MiniMax PreToolUse hook is missing")
		}
		if !hasPrompt {
			warnings = append(warnings, "MiniMax UserPromptSubmit hook is missing")
		}
	}
	installed := enabled && hasPre && hasPrompt
	if installed || anyMarker {
		for _, scriptPath := range []string{
			minimaxScriptPath(configPath, minimaxPreToolScript),
			minimaxScriptPath(configPath, minimaxPromptScript),
		} {
			info, err := os.Lstat(scriptPath)
			if os.IsNotExist(err) {
				warnings = append(warnings, "MiniMax hook script does not exist: "+scriptPath)
				continue
			}
			if err != nil {
				warnings = append(warnings, "MiniMax hook script unreadable: "+err.Error())
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				warnings = append(warnings, "foreign MiniMax hook script present; refusing to modify: "+scriptPath)
				continue
			}
			scriptData, readErr := os.ReadFile(scriptPath)
			if readErr != nil {
				warnings = append(warnings, "MiniMax hook script unreadable: "+readErr.Error())
			} else if !containsMarker(string(scriptData)) {
				warnings = append(warnings, "foreign MiniMax hook script present; refusing to modify: "+scriptPath)
			}
		}
	}
	return installed, warnings, nil
}
