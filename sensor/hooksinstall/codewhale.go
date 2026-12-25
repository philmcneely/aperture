package hooksinstall

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	codewhaleBlockBegin = "# aperture-decision-hook:begin"
	codewhaleBlockEnd   = "# aperture-decision-hook:end"
)

func codewhaleExpandHome(home, path string) string {
	path = strings.TrimSpace(path)
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		return filepath.Join(home, path[2:])
	}
	return path
}

// codewhaleConfigFile mirrors CodeWhale's user-global config resolution:
// CODEWHALE_CONFIG_PATH then legacy DEEPSEEK_CONFIG_PATH overrides, else
// $CODEWHALE_HOME/config.toml, else ~/.codewhale/config.toml when it exists or
// the legacy ~/.deepseek/config.toml when only that file exists.
func codewhaleConfigFile(home string) string {
	for _, variable := range []string{"CODEWHALE_CONFIG_PATH", "DEEPSEEK_CONFIG_PATH"} {
		if configured := codewhaleExpandHome(home, os.Getenv(variable)); configured != "" && filepath.IsAbs(configured) {
			return filepath.Clean(configured)
		}
	}
	if configured := strings.TrimSpace(os.Getenv("CODEWHALE_HOME")); configured != "" {
		configured = codewhaleExpandHome(home, configured)
		if configured != "" && filepath.IsAbs(configured) {
			return filepath.Join(filepath.Clean(configured), "config.toml")
		}
	}
	primary := filepath.Join(home, ".codewhale", "config.toml")
	if _, err := os.Stat(primary); err == nil {
		return primary
	}
	legacy := filepath.Join(home, ".deepseek", "config.toml")
	if _, err := os.Stat(legacy); err == nil {
		return legacy
	}
	return primary
}

// ── generated hook commands ─────────────────────────────────────────

// buildCodeWhaleToolCommand renders the tool_call_before gate. CodeWhale
// passes tool context in DEEPSEEK_TOOL_NAME/DEEPSEEK_TOOL_ARGS environment
// variables; the script answers with {"decision":"deny",...} JSON on stdout
// and stays silent (allow) otherwise. The config entry sets
// continue_on_error = false so host timeouts/spawn failures also fail closed.
func buildCodeWhaleToolCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,os,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    raw=os.environ.get("DEEPSEEK_TOOL_ARGS","")
    if not isinstance(raw,str): raw=""
    ti={}
    if raw.strip():
        try:
            parsed=json.loads(raw)
            if isinstance(parsed,dict):
                ti=parsed
            elif isinstance(parsed,str):
                try:
                    parsed2=json.loads(parsed)
                    if isinstance(parsed2,dict): ti=parsed2
                except Exception:
                    pass
        except Exception:
            pass
    cmd=""
    if isinstance(ti,dict) and ti:
        for key in ("command","cmd","commandline","shell_command"):
            v=ti.get(key)
            if isinstance(v,str) and v.strip():
                cmd=v
                break
            if isinstance(v,list):
                parts=[x if isinstance(x,str) else str(x) for x in v]
                if parts:
                    cmd=" ".join(parts)
                    break
    elif raw.strip():
        cmd=raw.strip()
    target=""
    if isinstance(ti,dict):
        for key in ("path","file_path","filePath","file"):
            v=ti.get(key)
            if isinstance(v,str) and v.strip():
                target=v
                break
    tool=os.environ.get("DEEPSEEK_TOOL_NAME","") or ""
    body=json.dumps({"agentId":"codewhale:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec!="allow":
        reason="Aperture "+str(r.get("rule",""))
        if dec=="hold":
            reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
        print(json.dumps({"decision":"deny","reason":reason}))
except Exception:
    print(json.dumps({"decision":"deny","reason":"Aperture endpoint unreachable - fail closed"}))'`
}

// buildCodeWhalePromptCommand renders the message_submit gate. CodeWhale
// passes {"event":"message_submit","text":...} on stdin; credential-shaped
// prompts exit 2 with a structured stdout reason (never echoing the prompt),
// while endpoint outage fails open silently by design.
func buildCodeWhalePromptCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    prompt=d.get("text","")
    if not isinstance(prompt,str) or not prompt:
        alt=d.get("prompt","")
        if isinstance(alt,str): prompt=alt
    body=json.dumps({"prompt":prompt}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
    r=json.load(_open(req))
    if r.get("decision")=="hold":
        pats=",".join(r.get("patterns",[]))
        reason="Aperture: credential-shaped content in prompt ("+pats+"). Remove the secret or vault it first: aperture-sensor secrets vault-push"
        print(json.dumps({"reason":reason}))
        sys.exit(2)
except SystemExit:
    raise
except Exception:
    pass'`
}

func codewhaleHooksBlock(includeTable bool, toolCommand, promptCommand string) string {
	var b strings.Builder
	b.WriteString(codewhaleBlockBegin + "\n")
	if includeTable {
		b.WriteString("[hooks]\n")
		b.WriteString("enabled = true\n\n")
	}
	b.WriteString("[[hooks.hooks]]\n")
	b.WriteString("name = \"aperture-decision\"\n")
	b.WriteString("event = \"tool_call_before\"\n")
	b.WriteString("command = " + pyString(toolCommand) + "\n")
	b.WriteString("timeout_secs = 10\n")
	b.WriteString("background = false\n")
	b.WriteString("continue_on_error = false\n\n")
	b.WriteString("[[hooks.hooks]]\n")
	b.WriteString("name = \"aperture-prompt-secret\"\n")
	b.WriteString("event = \"message_submit\"\n")
	b.WriteString("command = " + pyString(promptCommand) + "\n")
	b.WriteString("timeout_secs = 10\n")
	b.WriteString("background = false\n")
	b.WriteString("continue_on_error = true\n")
	b.WriteString(codewhaleBlockEnd + "\n")
	return b.String()
}

// ── marker block and TOML-safe merge ────────────────────────────────

func stripCodewhaleBlock(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	lines := strings.Split(string(data), "\n")
	kept := make([]string, 0, len(lines))
	inBlock := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == codewhaleBlockBegin {
			if inBlock {
				return nil, fmt.Errorf("hooks: malformed CodeWhale hook block (nested begin marker)")
			}
			inBlock = true
			continue
		}
		if trimmed == codewhaleBlockEnd {
			if !inBlock {
				return nil, fmt.Errorf("hooks: malformed CodeWhale hook block (orphan end marker)")
			}
			inBlock = false
			continue
		}
		if !inBlock {
			kept = append(kept, line)
		}
	}
	if inBlock {
		return nil, fmt.Errorf("hooks: unterminated CodeWhale hook block; refusing to touch config")
	}
	base := strings.TrimRight(strings.Join(kept, "\n"), "\n")
	if base == "" {
		return nil, nil
	}
	return []byte(base + "\n"), nil
}

type codewhaleConfigScan struct {
	lines              []string
	hasHooksDefinition bool
	hasHooksTable      bool
	enabledLine        int
	enabledValue       string
}

func scanCodewhaleConfig(base []byte) (*codewhaleConfigScan, error) {
	scan := &codewhaleConfigScan{enabledLine: -1}
	if len(base) == 0 {
		return scan, nil
	}
	text := strings.TrimSuffix(string(base), "\n")
	if text == "" {
		return scan, nil
	}
	lines := strings.Split(text, "\n")
	scan.lines = lines

	currentKind, currentName := "", ""
	multiline := ""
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
				if scan.hasHooksTable {
					return nil, fmt.Errorf("hooks: duplicate [hooks] table in CodeWhale config; refusing to touch")
				}
				scan.hasHooksTable = true
				scan.hasHooksDefinition = true
			case kind == "array" && name == "hooks":
				return nil, fmt.Errorf("hooks: existing [[hooks]] array table conflicts with CodeWhale lifecycle hooks; refusing to touch")
			case kind == "table" && name == "hooks.hooks":
				return nil, fmt.Errorf("hooks: existing [hooks.hooks] table conflicts with CodeWhale lifecycle hook entries; refusing to touch")
			case name == "hooks" || strings.HasPrefix(name, "hooks."):
				scan.hasHooksDefinition = true
			}
			if name != "hooks" && name != "hooks.hooks" {
				// Sub-tables still establish that the hooks table exists, but
				// only the exact [hooks] table carries enabled/hooks keys.
			}
			currentKind, currentName = kind, name
			continue
		}
		if currentName == "" {
			if key, _, ok := splitTomlAssignment(trimmed); ok {
				norm := normalizeTomlKey(key)
				if norm == "hooks" || strings.HasPrefix(norm, "hooks.") {
					return nil, fmt.Errorf("hooks: existing top-level hooks key in CodeWhale config is unsupported; refusing to touch")
				}
			}
		} else if currentKind == "table" && currentName == "hooks" {
			if key, val, ok := splitTomlAssignment(trimmed); ok {
				norm := normalizeTomlKey(key)
				switch {
				case norm == "enabled":
					value := tomlScalarValue(val)
					if value != "true" && value != "false" {
						return nil, fmt.Errorf("hooks: existing CodeWhale hooks.enabled is malformed; refusing to touch")
					}
					scan.enabledLine = i
					scan.enabledValue = value
				case norm == "hooks" || strings.HasPrefix(norm, "hooks."):
					return nil, fmt.Errorf("hooks: existing CodeWhale [hooks].hooks definition is unsupported; refusing to touch")
				}
			}
		}
		multiline = advanceTomlMultiline(line, "")
	}
	if multiline != "" {
		return nil, fmt.Errorf("hooks: malformed CodeWhale config (unterminated multiline string); refusing to touch")
	}
	return scan, nil
}

func prepareCodewhaleConfig(base []byte) ([]byte, *codewhaleConfigScan, error) {
	scan, err := scanCodewhaleConfig(base)
	if err != nil {
		return nil, nil, err
	}
	if scan.enabledLine >= 0 && scan.enabledValue == "false" {
		line := scan.lines[scan.enabledLine]
		if idx := strings.IndexByte(line, '='); idx >= 0 {
			rest := line[idx+1:]
			if valIdx := strings.Index(rest, "false"); valIdx >= 0 {
				rest = rest[:valIdx] + "true" + rest[valIdx+len("false"):]
				scan.lines[scan.enabledLine] = line[:idx+1] + rest
				scan.enabledValue = "true"
			}
		}
	}
	if len(scan.lines) == 0 {
		return nil, scan, nil
	}
	return []byte(strings.Join(scan.lines, "\n") + "\n"), scan, nil
}

func parseTomlHeader(trimmed string) (kind, name string, ok bool) {
	if !strings.HasPrefix(trimmed, "[") {
		return "", "", false
	}
	kind = "table"
	rest := trimmed[1:]
	if strings.HasPrefix(rest, "[") {
		kind = "array"
		rest = rest[1:]
	}
	var inner string
	if kind == "array" {
		idx := strings.Index(rest, "]]")
		if idx < 0 {
			return "", "", false
		}
		inner = rest[:idx]
		trailer := strings.TrimSpace(rest[idx+2:])
		if trailer != "" && !strings.HasPrefix(trailer, "#") {
			return "", "", false
		}
	} else {
		idx := strings.IndexByte(rest, ']')
		if idx < 0 {
			return "", "", false
		}
		inner = rest[:idx]
		trailer := strings.TrimSpace(rest[idx+1:])
		if trailer != "" && !strings.HasPrefix(trailer, "#") {
			return "", "", false
		}
	}
	name = normalizeTomlKey(inner)
	if name == "" {
		return "", "", false
	}
	return kind, name, true
}

func splitTomlAssignment(trimmed string) (key, val string, ok bool) {
	idx := strings.IndexByte(trimmed, '=')
	if idx <= 0 {
		return "", "", false
	}
	key = strings.TrimSpace(trimmed[:idx])
	if key == "" {
		return "", "", false
	}
	return key, trimmed[idx+1:], true
}

func normalizeTomlKey(raw string) string {
	parts := strings.Split(raw, ".")
	for i, part := range parts {
		part = strings.TrimSpace(part)
		if len(part) >= 2 && ((part[0] == '"' && part[len(part)-1] == '"') || (part[0] == '\'' && part[len(part)-1] == '\'')) {
			part = part[1 : len(part)-1]
		}
		parts[i] = part
	}
	return strings.Join(parts, ".")
}

func stripTomlComment(s string) string {
	inBasic, inLiteral, escaped := false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inBasic {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inBasic = false
			}
			continue
		}
		if inLiteral {
			if c == '\'' {
				inLiteral = false
			}
			continue
		}
		switch c {
		case '"':
			inBasic = true
		case '\'':
			inLiteral = true
		case '#':
			return s[:i]
		}
	}
	return s
}

func tomlScalarValue(val string) string {
	return strings.TrimSpace(stripTomlComment(val))
}

func advanceTomlMultiline(line, open string) string {
	i := 0
	for i < len(line) {
		if open != "" {
			if open == "'''" {
				idx := strings.Index(line[i:], "'''")
				if idx < 0 {
					return open
				}
				i += idx + 3
				open = ""
				continue
			}
			found := -1
			for j := i; j+2 < len(line); j++ {
				if line[j] == '"' && line[j+1] == '"' && line[j+2] == '"' {
					backslashes := 0
					for k := j - 1; k >= i && line[k] == '\\'; k-- {
						backslashes++
					}
					if backslashes%2 == 0 {
						found = j
						break
					}
				}
			}
			if found < 0 {
				return open
			}
			i = found + 3
			open = ""
			continue
		}
		switch line[i] {
		case '#':
			return ""
		case '"':
			if strings.HasPrefix(line[i:], `"""`) {
				open = `"""`
				i += 3
				continue
			}
			i++
			for i < len(line) {
				if line[i] == '\\' {
					i += 2
					continue
				}
				if line[i] == '"' {
					i++
					break
				}
				i++
			}
		case '\'':
			if strings.HasPrefix(line[i:], `'''`) {
				open = `'''`
				i += 3
				continue
			}
			i++
			for i < len(line) && line[i] != '\'' {
				i++
			}
			if i < len(line) {
				i++
			}
		default:
			i++
		}
	}
	return open
}

func codewhaleConfigWithHooks(existing []byte, toolCommand, promptCommand string) ([]byte, error) {
	base, err := stripCodewhaleBlock(existing)
	if err != nil {
		return nil, err
	}
	prepared, scan, err := prepareCodewhaleConfig(base)
	if err != nil {
		return nil, err
	}
	block := codewhaleHooksBlock(!scan.hasHooksDefinition, toolCommand, promptCommand)
	if len(prepared) == 0 {
		return []byte(block), nil
	}
	return append(prepared, []byte("\n"+block)...), nil
}

func InstallCodeWhale(configPath, endpoint, tokenFile string) error {
	_, err := installCodeWhaleOpt(configPath, endpoint, tokenFile, false)
	return err
}

func installCodeWhaleOpt(configPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	existing, err := os.ReadFile(configPath)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if os.IsNotExist(err) {
		existing = nil
	}
	updated, err := codewhaleConfigWithHooks(existing, buildCodeWhaleToolCommand(endpoint, tokenFile), buildCodeWhalePromptCommand(endpoint, tokenFile))
	if err != nil {
		return false, err
	}
	return writeRawOpt(configPath, updated, dryRun)
}

func UninstallCodeWhale(configPath string) error {
	existing, err := os.ReadFile(configPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	updated, err := stripCodewhaleBlock(existing)
	if err != nil {
		return err
	}
	if updated == nil {
		updated = []byte{}
	}
	_, err = writeRawOpt(configPath, updated, false)
	return err
}

func codewhaleStatus(configPath string) (bool, []string, error) {
	data, err := os.ReadFile(configPath)
	if os.IsNotExist(err) {
		return false, []string{"config file does not exist"}, nil
	}
	if err != nil {
		return false, nil, err
	}
	text := string(data)
	if strings.Contains(text, codewhaleBlockBegin) && !strings.Contains(text, codewhaleBlockEnd) {
		return false, []string{"CodeWhale hook block is missing its end marker"}, nil
	}
	if strings.Contains(text, codewhaleBlockEnd) && !strings.Contains(text, codewhaleBlockBegin) {
		return false, []string{"CodeWhale hook block is missing its begin marker"}, nil
	}
	stripped, err := stripCodewhaleBlock(data)
	if err != nil {
		return false, []string{err.Error()}, nil
	}
	if !strings.Contains(text, codewhaleBlockBegin) {
		return false, nil, nil
	}
	installed := containsMarker(text) &&
		strings.Contains(text, `name = "aperture-decision"`) &&
		strings.Contains(text, `name = "aperture-prompt-secret"`) &&
		strings.Contains(text, `event = "tool_call_before"`) &&
		strings.Contains(text, `event = "message_submit"`) &&
		strings.Contains(text, `continue_on_error = false`) &&
		strings.Contains(text, `background = false`)
	if !installed {
		return false, []string{"CodeWhale hook block is incomplete or not Aperture-managed"}, nil
	}
	var warnings []string
	if scan, err := scanCodewhaleConfig(stripped); err != nil {
		warnings = append(warnings, "CodeWhale hooks config could not be verified: "+err.Error())
	} else if scan.hasHooksTable && scan.enabledValue == "false" {
		warnings = append(warnings, "existing [hooks].enabled is false; CodeWhale will not run Aperture hooks")
	}
	return true, warnings, nil
}
