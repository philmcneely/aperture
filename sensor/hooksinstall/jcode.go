package hooksinstall

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	jcodeBlockBegin = "# aperture-decision-hook:begin"
	jcodeBlockEnd   = "# aperture-decision-hook:end"
)

func jcodeExpandHome(home, path string) string {
	path = strings.TrimSpace(path)
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		return filepath.Join(home, path[2:])
	}
	return path
}

func jcodeHomeDir(home string) string {
	if configured := strings.TrimSpace(os.Getenv("JCODE_HOME")); configured != "" {
		return filepath.Clean(jcodeExpandHome(home, configured))
	}
	return filepath.Join(home, ".jcode")
}

func jcodeConfigFile(home string) string {
	return filepath.Join(jcodeHomeDir(home), "config.toml")
}

func jcodeHookScriptPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "hooks", "aperture_pre_tool.py")
}

func jcodeHookArg(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
	return `"` + s + `"`
}

func buildJcodeHookScript(endpoint, tokenFile string) string {
	endpointB64 := base64.StdEncoding.EncodeToString([]byte(endpoint + "/decide"))
	tokenB64 := base64.StdEncoding.EncodeToString([]byte(tokenFile))
	return "#!/usr/bin/env python3\n# " + marker + `
import base64,json,os,sys,urllib.request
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
    ti=json.load(sys.stdin)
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
    for key in ("file_path","filePath","path"):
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
    tool=os.environ.get("JCODE_HOOK_TOOL_NAME","") or ""
    body=json.dumps({"agentId":"jcode:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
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

func stripJcodeBlock(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	lines := strings.Split(string(data), "\n")
	kept := make([]string, 0, len(lines))
	inBlock := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == jcodeBlockBegin {
			if inBlock {
				return nil, fmt.Errorf("hooks: malformed jcode hook block (nested begin marker)")
			}
			inBlock = true
			continue
		}
		if trimmed == jcodeBlockEnd {
			if !inBlock {
				return nil, fmt.Errorf("hooks: malformed jcode hook block (orphan end marker)")
			}
			inBlock = false
			continue
		}
		if !inBlock {
			kept = append(kept, line)
		}
	}
	if inBlock {
		return nil, fmt.Errorf("hooks: unterminated jcode hook block; refusing to touch config")
	}
	base := strings.TrimRight(strings.Join(kept, "\n"), "\n")
	if base == "" {
		return nil, nil
	}
	return []byte(base + "\n"), nil
}

func jcodeConfigWithHook(existing []byte, scriptPath string) ([]byte, error) {
	base, err := stripJcodeBlock(existing)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSuffix(string(base), "\n")
	var lines []string
	if text != "" {
		lines = strings.Split(text, "\n")
	}
	currentKind, currentName := "", ""
	multiline := ""
	hasHooksTable := false
	hooksLine := -1
	for i, line := range lines {
		if multiline != "" {
			multiline = advanceTomlMultiline(line, multiline)
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if kind, name, ok := parseTomlHeader(trimmed); ok {
			switch {
			case kind == "table" && name == "hooks":
				if hasHooksTable {
					return nil, fmt.Errorf("hooks: duplicate [hooks] table in jcode config; refusing to touch")
				}
				hasHooksTable = true
				hooksLine = i
			case kind == "array" && name == "hooks":
				return nil, fmt.Errorf("hooks: existing [[hooks]] array table conflicts with jcode lifecycle hooks; refusing to touch")
			case name == "hooks" || strings.HasPrefix(name, "hooks."):
				return nil, fmt.Errorf("hooks: existing jcode [hooks.*] subtable is unsupported; refusing to touch")
			}
			currentKind, currentName = kind, name
			continue
		}
		if currentName == "" {
			if key, _, ok := splitTomlAssignment(trimmed); ok {
				norm := normalizeTomlKey(key)
				if norm == "hooks" || strings.HasPrefix(norm, "hooks.") {
					return nil, fmt.Errorf("hooks: existing top-level hooks definition in jcode config is unsupported; refusing to touch")
				}
			}
		} else if currentKind == "table" && currentName == "hooks" {
			if key, _, ok := splitTomlAssignment(trimmed); ok {
				norm := normalizeTomlKey(key)
				if norm == "pre_tool" || strings.HasPrefix(norm, "pre_tool.") {
					return nil, fmt.Errorf("hooks: existing jcode [hooks].pre_tool is configured; refusing to overwrite")
				}
			}
		}
		multiline = advanceTomlMultiline(line, "")
	}
	if multiline != "" {
		return nil, fmt.Errorf("hooks: malformed jcode config (unterminated multiline string); refusing to touch")
	}
	command := "python3 " + jcodeHookArg(scriptPath)
	keyLine := "pre_tool = " + pyString(command)
	if !hasHooksTable {
		block := jcodeBlockBegin + "\n[hooks]\n" + keyLine + "\n" + jcodeBlockEnd + "\n"
		if len(base) == 0 {
			return []byte(block), nil
		}
		return append(append([]byte{}, base...), []byte("\n"+block)...), nil
	}
	insert := []string{jcodeBlockBegin, keyLine, jcodeBlockEnd}
	newLines := make([]string, 0, len(lines)+len(insert))
	newLines = append(newLines, lines[:hooksLine+1]...)
	newLines = append(newLines, insert...)
	newLines = append(newLines, lines[hooksLine+1:]...)
	return []byte(strings.Join(newLines, "\n") + "\n"), nil
}

func InstallJcode(configPath, endpoint, tokenFile string) error {
	_, err := installJcodeOpt(configPath, endpoint, tokenFile, false)
	return err
}

func installJcodeOpt(configPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	existing, err := os.ReadFile(configPath)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if os.IsNotExist(err) {
		existing = nil
	}
	scriptPath := jcodeHookScriptPath(configPath)
	updatedConfig, err := jcodeConfigWithHook(existing, scriptPath)
	if err != nil {
		return false, err
	}
	existingScript, scriptErr := os.ReadFile(scriptPath)
	if scriptErr == nil && !containsMarker(string(existingScript)) {
		return false, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", scriptPath)
	}
	if scriptErr != nil && !os.IsNotExist(scriptErr) {
		return false, scriptErr
	}
	scriptExisted := scriptErr == nil
	scriptChanged, err := writeRawOpt(scriptPath, []byte(buildJcodeHookScript(endpoint, tokenFile)), dryRun)
	if err != nil {
		return false, err
	}
	configChanged, err := writeRawOpt(configPath, updatedConfig, dryRun)
	if err != nil {
		if !dryRun && !scriptExisted {
			_ = os.Remove(scriptPath)
			_ = os.Remove(filepath.Dir(scriptPath))
		}
		return false, err
	}
	return scriptChanged || configChanged, nil
}

func UninstallJcode(configPath string) error {
	scriptPath := jcodeHookScriptPath(configPath)
	scriptData, scriptErr := os.ReadFile(scriptPath)
	if scriptErr != nil && !os.IsNotExist(scriptErr) {
		return scriptErr
	}
	if scriptErr == nil && !containsMarker(string(scriptData)) {
		return fmt.Errorf("hooks: %s is not Aperture-managed, refusing to remove", scriptPath)
	}
	existing, err := os.ReadFile(configPath)
	if err == nil {
		updated, stripErr := stripJcodeBlock(existing)
		if stripErr != nil {
			return stripErr
		}
		if updated == nil {
			updated = []byte{}
		}
		if _, writeErr := writeRawOpt(configPath, updated, false); writeErr != nil {
			return writeErr
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if scriptErr == nil {
		if err := os.Remove(scriptPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		_ = os.Remove(filepath.Dir(scriptPath))
	}
	return nil
}

func jcodeStatus(configPath string) (bool, []string, error) {
	data, err := os.ReadFile(configPath)
	if os.IsNotExist(err) {
		return false, []string{"config file does not exist"}, nil
	}
	if err != nil {
		return false, nil, err
	}
	text := string(data)
	if strings.Contains(text, jcodeBlockBegin) && !strings.Contains(text, jcodeBlockEnd) {
		return false, []string{"jcode hook block is missing its end marker"}, nil
	}
	if strings.Contains(text, jcodeBlockEnd) && !strings.Contains(text, jcodeBlockBegin) {
		return false, []string{"jcode hook block is missing its begin marker"}, nil
	}
	if _, err := stripJcodeBlock(data); err != nil {
		return false, []string{err.Error()}, nil
	}
	if !strings.Contains(text, jcodeBlockBegin) {
		return false, nil, nil
	}
	if !containsMarker(text) || !strings.Contains(text, "pre_tool =") {
		return false, []string{"jcode hook block is incomplete or not Aperture-managed"}, nil
	}
	var warnings []string
	scriptPath := jcodeHookScriptPath(configPath)
	scriptData, scriptErr := os.ReadFile(scriptPath)
	if os.IsNotExist(scriptErr) {
		warnings = append(warnings, "jcode hook script does not exist: "+scriptPath)
	} else if scriptErr != nil {
		warnings = append(warnings, "jcode hook script unreadable: "+scriptErr.Error())
	} else if !containsMarker(string(scriptData)) {
		warnings = append(warnings, "foreign jcode hook script present; refusing to modify: "+scriptPath)
	}
	return true, warnings, nil
}
