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
	freehandPreBashScript = "aperture-decision-hook-pre-bash.py"
)

func freehandHomeDir(home string) string {
	if configured := strings.TrimSpace(os.Getenv("FREEHAND_HOME")); configured != "" {
		return filepath.Clean(configured)
	}
	return filepath.Join(home, ".freehand")
}

func freehandConfigFile(home string) string {
	return filepath.Join(freehandHomeDir(home), "config.json")
}

func freehandScriptPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "hooks", freehandPreBashScript)
}

func freehandShellArg(path string) string {
	path = strings.ReplaceAll(path, `"`, `\"`)
	path = strings.ReplaceAll(path, `$`, `\$`)
	path = strings.ReplaceAll(path, "`", "\\`")
	return `"` + path + `"`
}

func buildFreehandPreBashScript(endpoint, tokenFile string) string {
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
    sys.stderr.write(reason+"\n")
    sys.exit(2)
try:
    d=json.load(sys.stdin)
    if not isinstance(d,dict):
        d={}
    cmd=d.get("command","")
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
    body=json.dumps({"agentId":"freehand:default","toolName":"bash","toolClass":"","riskSignals":[],"command":cmd,"targetPath":""}).encode()
    req=urllib.request.Request(ENDPOINT,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec!="allow":
        reason="Aperture "+str(r.get("rule",""))
        if dec=="hold":
            reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
        _deny(reason)
except SystemExit:
    raise
except Exception:
    _deny("Aperture endpoint unreachable - fail closed")
`
}

func readFreehandConfig(path string) ([]byte, bool, error) {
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

func parseFreehandConfig(data []byte) (map[string]any, error) {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("hooks: existing Freehand config.json is malformed, refusing to touch: %w", err)
	}
	if doc == nil {
		return nil, fmt.Errorf("hooks: existing Freehand config.json must contain a JSON object; refusing to touch")
	}
	if err := freehandValidateConfig(doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func freehandValidateConfig(doc map[string]any) error {
	rawHooks, exists := doc["hooks"]
	if !exists {
		return nil
	}
	hooks, ok := rawHooks.(map[string]any)
	if !ok {
		return fmt.Errorf("hooks: existing Freehand config.json hooks field must be an object; refusing to touch")
	}
	if raw, ok := hooks["pre_bash"]; ok {
		switch raw.(type) {
		case string, map[string]any, []any:
		default:
			return fmt.Errorf("hooks: existing Freehand config.json hooks.pre_bash must be a string, object, or array; refusing to touch")
		}
	}
	return nil
}

func freehandEntryCommand(v any) string {
	switch e := v.(type) {
	case string:
		return e
	case map[string]any:
		if cmd, ok := e["command"].(string); ok {
			return cmd
		}
	}
	return ""
}

func freehandEntryManaged(v any) bool {
	return containsMarker(freehandEntryCommand(v))
}

func freehandPreBashEntries(raw any) ([]any, error) {
	switch v := raw.(type) {
	case nil:
		return nil, nil
	case string, map[string]any:
		return []any{v}, nil
	case []any:
		return v, nil
	default:
		return nil, fmt.Errorf("hooks: existing Freehand config.json hooks.pre_bash must be a string, object, or array; refusing to touch")
	}
}

func freehandUpsertPreBash(doc map[string]any, entry map[string]any) error {
	hooks, _ := doc["hooks"].(map[string]any)
	if hooks == nil {
		hooks = map[string]any{}
	}
	entries, err := freehandPreBashEntries(hooks["pre_bash"])
	if err != nil {
		return err
	}
	kept := make([]any, 0, len(entries)+1)
	for _, e := range entries {
		if !freehandEntryManaged(e) {
			kept = append(kept, e)
		}
	}
	kept = append(kept, entry)
	hooks["pre_bash"] = kept
	doc["hooks"] = hooks
	return nil
}

func freehandRemovePreBash(doc map[string]any) (bool, error) {
	hooks, _ := doc["hooks"].(map[string]any)
	if hooks == nil {
		return false, nil
	}
	raw, exists := hooks["pre_bash"]
	if !exists {
		return false, nil
	}
	entries, err := freehandPreBashEntries(raw)
	if err != nil {
		return false, err
	}
	kept := make([]any, 0, len(entries))
	removed := false
	for _, e := range entries {
		if freehandEntryManaged(e) {
			removed = true
			continue
		}
		kept = append(kept, e)
	}
	if !removed {
		return false, nil
	}
	if len(kept) == 0 {
		delete(hooks, "pre_bash")
	} else {
		hooks["pre_bash"] = kept
	}
	doc["hooks"] = hooks
	return true, nil
}

func freehandEventHasMarker(doc map[string]any, event string) bool {
	hooks, _ := doc["hooks"].(map[string]any)
	for _, entry := range freehandEventEntries(hooks[event]) {
		if freehandEntryManaged(entry) {
			return true
		}
	}
	return false
}

func freehandEventEntries(raw any) []any {
	switch v := raw.(type) {
	case string, map[string]any:
		return []any{v}
	case []any:
		return v
	}
	return nil
}

func InstallFreehand(configPath, endpoint, tokenFile string) error {
	_, err := installFreehandOpt(configPath, endpoint, tokenFile, false)
	return err
}

func installFreehandOpt(configPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	existing, exists, err := readFreehandConfig(configPath)
	if err != nil {
		return false, err
	}
	doc := map[string]any{}
	if exists {
		doc, err = parseFreehandConfig(existing)
		if err != nil {
			return false, err
		}
	}
	scriptPath := freehandScriptPath(configPath)
	entry := map[string]any{
		"command":   "python3 " + freehandShellArg(scriptPath),
		"timeout_s": 10,
	}
	if err := freehandUpsertPreBash(doc, entry); err != nil {
		return false, err
	}
	updatedConfig, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return false, err
	}
	updatedConfig = append(updatedConfig, '\n')

	existingScript := false
	if info, err := os.Lstat(scriptPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return false, fmt.Errorf("hooks: existing %s is not a regular file, refusing to overwrite", scriptPath)
		}
		data, err := os.ReadFile(scriptPath)
		if err != nil {
			return false, err
		}
		if !containsMarker(string(data)) {
			return false, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", scriptPath)
		}
		existingScript = true
	} else if !os.IsNotExist(err) {
		return false, err
	}

	scriptChanged, err := writeRawOpt(scriptPath, []byte(buildFreehandPreBashScript(endpoint, tokenFile)), dryRun)
	if err != nil {
		return false, err
	}
	configChanged, err := writeRawOpt(configPath, updatedConfig, dryRun)
	if err != nil {
		if !dryRun && !existingScript {
			_ = os.Remove(scriptPath)
			_ = os.Remove(filepath.Join(filepath.Dir(configPath), "hooks"))
		}
		return false, err
	}
	return scriptChanged || configChanged, nil
}

func UninstallFreehand(configPath string) error {
	scriptPath := freehandScriptPath(configPath)
	existingScript := false
	if info, err := os.Lstat(scriptPath); err == nil {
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
		existingScript = true
	} else if !os.IsNotExist(err) {
		return err
	}
	existing, exists, err := readFreehandConfig(configPath)
	if err != nil {
		return err
	}
	if exists {
		doc, err := parseFreehandConfig(existing)
		if err != nil {
			return err
		}
		changed, err := freehandRemovePreBash(doc)
		if err != nil {
			return err
		}
		if changed {
			updated, err := json.MarshalIndent(doc, "", "  ")
			if err != nil {
				return err
			}
			updated = append(updated, '\n')
			if _, err := writeRawOpt(configPath, updated, false); err != nil {
				return err
			}
		}
	}
	if existingScript {
		if err := os.Remove(scriptPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		_ = os.Remove(filepath.Join(filepath.Dir(configPath), "hooks"))
	}
	return nil
}

func freehandStatus(configPath string) (bool, []string, error) {
	data, exists, err := readFreehandConfig(configPath)
	if err != nil {
		return false, nil, err
	}
	if !exists {
		return false, []string{"config file does not exist"}, nil
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		return false, []string{"config.json is not valid JSON"}, nil
	}
	if err := freehandValidateConfig(doc); err != nil {
		return false, []string{err.Error()}, nil
	}
	installed := freehandEventHasMarker(doc, "pre_bash")
	var warnings []string
	if installed {
		scriptPath := freehandScriptPath(configPath)
		info, err := os.Lstat(scriptPath)
		if os.IsNotExist(err) {
			warnings = append(warnings, "Freehand hook script does not exist: "+scriptPath)
		} else if err != nil {
			warnings = append(warnings, "Freehand hook script unreadable: "+err.Error())
		} else if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			warnings = append(warnings, "foreign Freehand hook script present; refusing to modify: "+scriptPath)
		} else {
			scriptData, readErr := os.ReadFile(scriptPath)
			if readErr != nil {
				warnings = append(warnings, "Freehand hook script unreadable: "+readErr.Error())
			} else if !containsMarker(string(scriptData)) {
				warnings = append(warnings, "foreign Freehand hook script present; refusing to modify: "+scriptPath)
			}
		}
	}
	return installed, warnings, nil
}
