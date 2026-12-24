package hooksinstall

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	vibeBlockBegin = "# aperture-decision-hook:begin"
	vibeBlockEnd   = "# aperture-decision-hook:end"
)

func vibeHomeDir(home string) string {
	if configured := strings.TrimSpace(os.Getenv("VIBE_HOME")); configured != "" {
		if strings.HasPrefix(configured, "~/") {
			configured = filepath.Join(home, configured[2:])
		}
		return filepath.Clean(configured)
	}
	return filepath.Join(home, ".vibe")
}

func buildVibeDecisionCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") if isinstance(d.get("tool_input"),dict) else {}
    if not ti and isinstance(d.get("toolInput"),dict):
        ti=d.get("toolInput")
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    target=""
    if isinstance(ti,dict):
        for key in ("file_path","filePath","path"):
            v=ti.get(key)
            if isinstance(v,str) and v:
                target=v
                break
    tool=d.get("tool_name") or d.get("toolName") or ""
    body=json.dumps({"agentId":"vibe:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec=="allow":
        pass
    else:
        reason="Aperture "+str(r.get("rule",""))
        if dec=="hold":
            reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
        print(json.dumps({"decision":"deny","reason":reason}))
except Exception:
    print(json.dumps({"decision":"deny","reason":"Aperture endpoint unreachable - fail closed"}))'`
}

func buildVibePromptCommand(endpoint, tokenFile string) string {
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
        print(json.dumps({"decision":"deny","reason":reason}))
except Exception:
    pass'`
}

func stripVibeBlock(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	lines := strings.Split(string(data), "\n")
	kept := make([]string, 0, len(lines))
	inBlock := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == vibeBlockBegin {
			if inBlock {
				return nil, fmt.Errorf("hooks: malformed Vibe hook block (nested begin marker)")
			}
			inBlock = true
			continue
		}
		if trimmed == vibeBlockEnd {
			if !inBlock {
				return nil, fmt.Errorf("hooks: malformed Vibe hook block (orphan end marker)")
			}
			inBlock = false
			continue
		}
		if !inBlock {
			kept = append(kept, line)
		}
	}
	if inBlock {
		return nil, fmt.Errorf("hooks: unterminated Vibe hook block; refusing to touch config")
	}
	base := strings.TrimRight(strings.Join(kept, "\n"), "\n")
	if base == "" {
		return nil, nil
	}
	return []byte(base + "\n"), nil
}

func vibeConfigWithHooks(existing []byte, decisionCommand, promptCommand string) ([]byte, error) {
	base, err := stripVibeBlock(existing)
	if err != nil {
		return nil, err
	}
	block := vibeBlockBegin + "\n" +
		"[[hooks]]\n" +
		"name = \"aperture-pre-tool\"\n" +
		"type = \"pre_tool\"\n" +
		"match = \"*\"\n" +
		"command = " + pyString(decisionCommand) + "\n" +
		"timeout = 10.0\n" +
		"strict = true\n" +
		"description = \"Aperture pre-tool policy\"\n\n" +
		"[[hooks]]\n" +
		"name = \"aperture-pre-agent\"\n" +
		"type = \"pre_agent\"\n" +
		"match = \"main\"\n" +
		"command = " + pyString(promptCommand) + "\n" +
		"timeout = 10.0\n" +
		"strict = false\n" +
		"description = \"Aperture prompt-secret prevention\"\n" +
		vibeBlockEnd + "\n"
	if len(base) == 0 {
		return []byte(block), nil
	}
	return []byte(string(base) + "\n" + block), nil
}

func InstallVibe(configPath, endpoint, tokenFile string) error {
	_, err := installVibeOpt(configPath, endpoint, tokenFile, false)
	return err
}

func installVibeOpt(configPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	existing, err := os.ReadFile(configPath)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if os.IsNotExist(err) {
		existing = nil
	}
	updated, err := vibeConfigWithHooks(existing, buildVibeDecisionCommand(endpoint, tokenFile), buildVibePromptCommand(endpoint, tokenFile))
	if err != nil {
		return false, err
	}
	return writeRawOpt(configPath, updated, dryRun)
}

func UninstallVibe(configPath string) error {
	existing, err := os.ReadFile(configPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	updated, err := stripVibeBlock(existing)
	if err != nil {
		return err
	}
	if updated == nil {
		updated = []byte{}
	}
	_, err = writeRawOpt(configPath, updated, false)
	return err
}

func vibeStatus(configPath string) (bool, []string, error) {
	data, err := os.ReadFile(configPath)
	if os.IsNotExist(err) {
		return false, []string{"config file does not exist"}, nil
	}
	if err != nil {
		return false, nil, err
	}
	text := string(data)
	if strings.Contains(text, vibeBlockBegin) && !strings.Contains(text, vibeBlockEnd) {
		return false, []string{"Vibe hook block is missing its end marker"}, nil
	}
	if strings.Contains(text, vibeBlockEnd) && !strings.Contains(text, vibeBlockBegin) {
		return false, []string{"Vibe hook block is missing its begin marker"}, nil
	}
	installed := strings.Contains(text, vibeBlockBegin) && strings.Contains(text, vibeBlockEnd) &&
		containsMarker(text) &&
		strings.Contains(text, `type = "pre_tool"`) &&
		strings.Contains(text, `type = "pre_agent"`) &&
		strings.Contains(text, `name = "aperture-pre-tool"`) &&
		strings.Contains(text, `name = "aperture-pre-agent"`)
	return installed, nil, nil
}
