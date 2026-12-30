package hooksinstall

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"go.yaml.in/yaml/v3"
)

// jsB64String renders a JS expression that decodes s from base64. Keeping
// token-file paths and endpoints encoded avoids raw backslash, quote, and
// shell/Python escaping hazards in generated plugins (including Windows paths).
func jsB64String(s string) string {
	encoded := base64.StdEncoding.EncodeToString([]byte(s))
	return `Buffer.from(` + pyString(encoded) + `,"base64").toString("utf8")`
}

// ── Kimi Code CLI (config.toml [[hooks]]) ───────────────────────────

const kimiBlockBegin = "# aperture-decision-hook:begin"
const kimiBlockEnd = "# aperture-decision-hook:end"

func buildKimiCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") or d.get("toolInput") or {}
    if not isinstance(ti,dict): ti={}
    cmd=ti.get("command","") if isinstance(ti.get("command"),str) else ""
    target=""
    for key in ("path","file_path","filePath"):
        v=ti.get(key)
        if isinstance(v,str) and v:
            target=v
            break
    tool=d.get("tool_name") or d.get("toolName") or ""
    body=json.dumps({"agentId":"kimi-code:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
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
    sys.exit(2)'`
}

// buildKimiPromptCommand renders the Kimi UserPromptSubmit hook: scan the
// prompt at the loopback endpoint and deny credential-shaped submissions.
// Fails open on endpoint outage by design (no output, exit 0).
func buildKimiPromptCommand(endpoint, tokenFile string) string {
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
        print(json.dumps({"hookSpecificOutput":{"permissionDecision":"deny","permissionDecisionReason":reason}}))
except Exception:
    pass'`
}

func stripKimiBlock(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	lines := strings.Split(string(data), "\n")
	kept := make([]string, 0, len(lines))
	inBlock := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == kimiBlockBegin {
			if inBlock {
				return nil, fmt.Errorf("hooks: malformed Kimi hook block (nested begin marker)")
			}
			inBlock = true
			continue
		}
		if trimmed == kimiBlockEnd {
			if !inBlock {
				return nil, fmt.Errorf("hooks: malformed Kimi hook block (orphan end marker)")
			}
			inBlock = false
			continue
		}
		if !inBlock {
			kept = append(kept, line)
		}
	}
	if inBlock {
		return nil, fmt.Errorf("hooks: unterminated Kimi hook block; refusing to touch config")
	}
	base := strings.TrimRight(strings.Join(kept, "\n"), "\n")
	if base == "" {
		return nil, nil
	}
	return []byte(base + "\n"), nil
}

func kimiConfigWithHooks(existing []byte, preCommand, promptCommand string) ([]byte, error) {
	base, err := stripKimiBlock(existing)
	if err != nil {
		return nil, err
	}
	block := kimiBlockBegin + "\n" +
		"[[hooks]]\n" +
		"event = \"PreToolUse\"\n" +
		"matcher = \".*\"\n" +
		"command = " + pyString(preCommand) + "\n" +
		"timeout = 10\n\n" +
		"[[hooks]]\n" +
		"event = \"UserPromptSubmit\"\n" +
		"matcher = \".*\"\n" +
		"command = " + pyString(promptCommand) + "\n" +
		"timeout = 10\n" +
		kimiBlockEnd + "\n"
	if len(base) == 0 {
		return []byte(block), nil
	}
	return []byte(string(base) + "\n" + block), nil
}

func InstallKimi(configPath, endpoint, tokenFile string) error {
	_, err := installKimiOpt(configPath, endpoint, tokenFile, false)
	return err
}

func installKimiOpt(configPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	existing, err := os.ReadFile(configPath)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if os.IsNotExist(err) {
		existing = nil
	}
	updated, err := kimiConfigWithHooks(existing, buildKimiCommand(endpoint, tokenFile), buildKimiPromptCommand(endpoint, tokenFile))
	if err != nil {
		return false, err
	}
	return writeRawOpt(configPath, updated, dryRun)
}

func UninstallKimi(configPath string) error {
	existing, err := os.ReadFile(configPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	updated, err := stripKimiBlock(existing)
	if err != nil {
		return err
	}
	if updated == nil {
		updated = []byte{}
	}
	_, err = writeRawOpt(configPath, updated, false)
	return err
}

func kimiStatus(configPath string) (bool, []string, error) {
	data, err := os.ReadFile(configPath)
	if os.IsNotExist(err) {
		return false, []string{"config file does not exist"}, nil
	}
	if err != nil {
		return false, nil, err
	}
	text := string(data)
	if strings.Contains(text, kimiBlockBegin) && !strings.Contains(text, kimiBlockEnd) {
		return false, []string{"Kimi hook block is missing its end marker"}, nil
	}
	if strings.Contains(text, kimiBlockEnd) && !strings.Contains(text, kimiBlockBegin) {
		return false, []string{"Kimi hook block is missing its begin marker"}, nil
	}
	installed := strings.Contains(text, kimiBlockBegin) && strings.Contains(text, kimiBlockEnd) &&
		containsMarker(text) &&
		strings.Contains(text, `event = "PreToolUse"`) &&
		strings.Contains(text, `event = "UserPromptSubmit"`)
	return installed, nil, nil
}

// ── Cline CLI (global ~/.cline/hooks/PreToolUse.sh) ─────────────────

func buildClineScript(endpoint, tokenFile string) string {
	return "#!/usr/bin/env sh\n# " + marker + "\nexec python3 -c 'import base64,json,sys,urllib.request\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    tc=d.get("tool_call") if isinstance(d.get("tool_call"),dict) else {}
    pre=d.get("preToolUse") if isinstance(d.get("preToolUse"),dict) else {}
    inp=tc.get("input") if tc else pre.get("parameters")
    if isinstance(inp,str):
        try: inp=json.loads(inp)
        except Exception: inp={}
    if not isinstance(inp,dict): inp={}
    cmd=""
    v=inp.get("command")
    if isinstance(v,str): cmd=v
    elif isinstance(v,list): cmd=" ".join([x if isinstance(x,str) else str(x.get("command","") if isinstance(x,dict) else "") for x in v])
    if not cmd:
        v=inp.get("cmd")
        if isinstance(v,str): cmd=v
    if not cmd:
        v=inp.get("commands")
        if isinstance(v,list): cmd=" ".join([x.get("command","") if isinstance(x,dict) else str(x) for x in v])
    target=""
    for key in ("path","file_path","filePath"):
        v=inp.get(key)
        if isinstance(v,str) and v:
            target=v
            break
    tool=tc.get("name") if isinstance(tc.get("name"),str) else (pre.get("toolName") if isinstance(pre.get("toolName"),str) else "")
    body=json.dumps({"agentId":"cline:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec=="allow":
        print(json.dumps({"cancel":False}))
    else:
        reason="Aperture "+str(r.get("rule",""))
        if dec=="hold":
            reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
        print(json.dumps({"cancel":True,"errorMessage":reason}))
except Exception:
    print(json.dumps({"cancel":True,"errorMessage":"Aperture endpoint unreachable - fail closed"}))` + "'\n"
}

func buildClinePromptScript(endpoint, tokenFile string) string {
	return "#!/usr/bin/env sh\n# " + marker + "\nexec python3 -c 'import base64,json,sys,urllib.request\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ups=d.get("userPromptSubmit") if isinstance(d.get("userPromptSubmit"),dict) else {}
    prompt=ups.get("prompt","") if ups else (d.get("prompt","") or d.get("text",""))
    if not isinstance(prompt,str): prompt=""
    body=json.dumps({"prompt":prompt}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
    r=json.load(_open(req))
    if r.get("decision")=="hold":
        pats=",".join(r.get("patterns",[]))
        reason="Aperture: credential-shaped content in prompt ("+pats+"). Remove the secret or vault it first: aperture-sensor secrets vault-push"
        print(json.dumps({"cancel":True,"errorMessage":reason}))
    else:
        print(json.dumps({"cancel":False}))
except Exception:
    print(json.dumps({"cancel":False}))` + "'\n"
}

func writeOwnedExecutableOpt(path string, data []byte, dryRun bool) (bool, error) {
	existing, err := os.ReadFile(path)
	if err == nil && !containsMarker(string(existing)) {
		return false, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", path)
	}
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	changed, err := writeRawOpt(path, data, dryRun)
	if err != nil {
		return false, err
	}
	if changed && !dryRun {
		if err := os.Chmod(path, 0o700); err != nil {
			return false, err
		}
	}
	return changed, nil
}

func InstallCline(hooksDir, endpoint, tokenFile string) error {
	_, err := installClineOpt(hooksDir, endpoint, tokenFile, false)
	return err
}

var clineHookScripts = []string{"PreToolUse.sh", "UserPromptSubmit.sh"}
var clineIDEHookScripts = []string{"PreToolUse", "UserPromptSubmit"}

func installClineFilesOpt(hooksDir string, names []string, endpoint, tokenFile string, dryRun bool) (bool, error) {
	scripts := map[string]string{
		names[0]: buildClineScript(endpoint, tokenFile),
		names[1]: buildClinePromptScript(endpoint, tokenFile),
	}
	// Preflight both owned paths so a foreign script cannot leave a partial
	// install behind.
	for _, name := range names {
		path := filepath.Join(hooksDir, name)
		existing, err := os.ReadFile(path)
		if err == nil && !containsMarker(string(existing)) {
			return false, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", path)
		}
		if err != nil && !os.IsNotExist(err) {
			return false, err
		}
	}
	changed := false
	for _, name := range names {
		didChange, err := writeOwnedExecutableOpt(filepath.Join(hooksDir, name), []byte(scripts[name]), dryRun)
		if err != nil {
			return false, err
		}
		if didChange {
			changed = true
		}
	}
	return changed, nil
}

func installClineOpt(hooksDir, endpoint, tokenFile string, dryRun bool) (bool, error) {
	return installClineFilesOpt(hooksDir, clineHookScripts, endpoint, tokenFile, dryRun)
}

func uninstallClineFiles(hooksDir string, names []string) error {
	paths := make([]string, 0, len(names))
	for _, name := range names {
		paths = append(paths, filepath.Join(hooksDir, name))
	}
	found := false
	for _, scriptPath := range paths {
		existing, err := os.ReadFile(scriptPath)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !containsMarker(string(existing)) {
			return fmt.Errorf("hooks: %s is not Aperture-managed, refusing to remove", scriptPath)
		}
		found = true
	}
	if !found {
		return nil
	}
	for _, scriptPath := range paths {
		if err := os.Remove(scriptPath); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	_ = os.Remove(hooksDir)
	return nil
}

func UninstallCline(hooksDir string) error {
	return uninstallClineFiles(hooksDir, clineHookScripts)
}

func clineFilesStatus(hooksDir string, names []string) (bool, []string, error) {
	executable := true
	for _, name := range names {
		scriptPath := filepath.Join(hooksDir, name)
		data, err := os.ReadFile(scriptPath)
		if os.IsNotExist(err) {
			return false, []string{name + " does not exist"}, nil
		}
		if err != nil {
			return false, nil, err
		}
		if !containsMarker(string(data)) {
			return false, []string{"foreign " + name + " present; refusing to modify"}, nil
		}
		if runtime.GOOS != "windows" {
			if info, err := os.Stat(scriptPath); err == nil && info.Mode().Perm()&0o100 == 0 {
				executable = false
			}
		}
	}
	if !executable {
		return true, []string{"hook script is not executable"}, nil
	}
	return true, nil, nil
}

func clineStatus(hooksDir string) (bool, []string, error) {
	return clineFilesStatus(hooksDir, clineHookScripts)
}

// ── Cline IDE extension (~/Documents/Cline/Hooks/) ──────────────────

func InstallClineIDE(hooksDir, endpoint, tokenFile string) error {
	_, err := installClineIDEOpt(hooksDir, endpoint, tokenFile, false)
	return err
}

func installClineIDEOpt(hooksDir, endpoint, tokenFile string, dryRun bool) (bool, error) {
	return installClineFilesOpt(hooksDir, clineIDEHookScripts, endpoint, tokenFile, dryRun)
}

func UninstallClineIDE(hooksDir string) error {
	return uninstallClineFiles(hooksDir, clineIDEHookScripts)
}

func clineIDEStatus(hooksDir string) (bool, []string, error) {
	return clineFilesStatus(hooksDir, clineIDEHookScripts)
}

// ── Pi coding agent (global extension module) ───────────────────────

func buildPiExtension(endpoint, tokenFile string) string {
	return `// ` + marker + `
import { readFileSync } from "node:fs";

const ENDPOINT = ` + jsB64String(endpoint) + `;
const TOKEN_FILE = ` + jsB64String(tokenFile) + `;

async function decide(event) {
  const input = event && event.input && typeof event.input === "object" ? event.input : {};
  const command = typeof input.command === "string" ? input.command : (typeof input.cmd === "string" ? input.cmd : "");
  let targetPath = "";
  for (const key of ["path", "file_path", "filePath"]) {
    if (typeof input[key] === "string" && input[key]) { targetPath = input[key]; break; }
  }
  let token = "";
  try { token = readFileSync(TOKEN_FILE, "utf8").trim(); } catch {}
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const options = {
    method: "POST",
    headers,
    body: JSON.stringify({
      agentId: "pi:default",
      toolName: String(event && event.toolName ? event.toolName : ""),
      toolClass: "",
      riskSignals: [],
      command,
      targetPath,
    }),
  };
  if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
    options.signal = AbortSignal.timeout(10000);
  }
  const res = await fetch(ENDPOINT + "/decide", options);
  if (!res.ok) throw new Error("decision endpoint " + res.status);
  const body = await res.json();
  const dec = body && typeof body.decision === "string" ? body.decision : "hold";
  if (dec === "allow") return;
  let reason = "Aperture " + (body && body.rule ? body.rule : "");
  if (dec === "hold") reason += ": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry";
  return { block: true, reason };
}

async function scanPrompt(text) {
  if (typeof text !== "string" || !text) return "";
  let token = "";
  try { token = readFileSync(TOKEN_FILE, "utf8").trim(); } catch {}
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const options = {
    method: "POST",
    headers,
    body: JSON.stringify({ prompt: text }),
  };
  if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
    options.signal = AbortSignal.timeout(10000);
  }
  const res = await fetch(ENDPOINT + "/scan-prompt", options);
  if (!res.ok) throw new Error("scan-prompt endpoint " + res.status);
  const body = await res.json();
  if (!body || body.decision !== "hold") return "";
  const patterns = Array.isArray(body.patterns) ? body.patterns.join(",") : "";
  return "Aperture: credential-shaped content in prompt (" + patterns + "). Remove the secret or vault it first: aperture-sensor secrets vault-push";
}

export default function (pi) {
  pi.on("input", async (event, ctx) => {
    if (!event || typeof event.text !== "string") {
      return { action: "continue" };
    }
    try {
      const reason = await scanPrompt(event.text);
      if (reason) {
        if (ctx && ctx.ui && typeof ctx.ui.notify === "function") {
          ctx.ui.notify(reason, "warning");
        }
        return { action: "handled" };
      }
    } catch {}
    return { action: "continue" };
  });
  pi.on("tool_call", async (event) => {
    try {
      return await decide(event);
    } catch {
      return { block: true, reason: "Aperture endpoint unreachable - fail closed" };
    }
  });
}
`
}

func InstallPi(extensionsDir, endpoint, tokenFile string) error {
	_, err := installPiOpt(extensionsDir, endpoint, tokenFile, false)
	return err
}

func installPiOpt(extensionsDir, endpoint, tokenFile string, dryRun bool) (bool, error) {
	extPath := filepath.Join(extensionsDir, "aperture-decision.js")
	existing, err := os.ReadFile(extPath)
	if err == nil && !containsMarker(string(existing)) {
		return false, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", extPath)
	}
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	return writeRawOpt(extPath, []byte(buildPiExtension(endpoint, tokenFile)), dryRun)
}

func UninstallPi(extensionsDir string) error {
	extPath := filepath.Join(extensionsDir, "aperture-decision.js")
	existing, err := os.ReadFile(extPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !containsMarker(string(existing)) {
		return fmt.Errorf("hooks: %s is not Aperture-managed, refusing to remove", extPath)
	}
	if err := os.Remove(extPath); err != nil {
		return err
	}
	_ = os.Remove(extensionsDir)
	return nil
}

func piStatus(extensionsDir string) (bool, []string, error) {
	extPath := filepath.Join(extensionsDir, "aperture-decision.js")
	data, err := os.ReadFile(extPath)
	if os.IsNotExist(err) {
		return false, []string{"extension file does not exist"}, nil
	}
	if err != nil {
		return false, nil, err
	}
	if !containsMarker(string(data)) {
		return false, []string{"foreign extension file present; refusing to modify"}, nil
	}
	return true, nil, nil
}

// ── OpenClaw native hook-only plugin package ────────────────────────

func buildOpenClawIndex(endpoint, tokenFile string) string {
	return `// ` + marker + `
import { readFileSync } from "node:fs";
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";

const ENDPOINT = ` + jsB64String(endpoint) + `;
const TOKEN_FILE = ` + jsB64String(tokenFile) + `;

async function decide(event, ctx) {
  const params = event && event.params && typeof event.params === "object" ? event.params : {};
  const command = typeof params.command === "string" ? params.command : (typeof params.cmd === "string" ? params.cmd : "");
  let targetPath = "";
  for (const key of ["path", "file_path", "filePath", "target"]) {
    if (typeof params[key] === "string" && params[key]) { targetPath = params[key]; break; }
  }
  if (!targetPath && Array.isArray(params.paths) && typeof params.paths[0] === "string") targetPath = params.paths[0];
  let token = "";
  try { token = readFileSync(TOKEN_FILE, "utf8").trim(); } catch {}
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const options = {
    method: "POST",
    headers,
    body: JSON.stringify({
      agentId: ctx && ctx.agentId ? "openclaw:" + ctx.agentId : "openclaw:default",
      toolName: String(event && event.toolName ? event.toolName : ""),
      toolClass: "",
      riskSignals: [],
      command,
      targetPath,
    }),
  };
  if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
    options.signal = AbortSignal.timeout(10000);
  }
  const res = await fetch(ENDPOINT + "/decide", options);
  if (!res.ok) throw new Error("decision endpoint " + res.status);
  const body = await res.json();
  const dec = body && typeof body.decision === "string" ? body.decision : "hold";
  if (dec === "allow") return;
  let reason = "Aperture " + (body && body.rule ? body.rule : "");
  if (dec === "hold") reason += ": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry";
  return { block: true, blockReason: reason };
}

async function scanPrompt(event) {
  const prompt = event && typeof event.prompt === "string" ? event.prompt : "";
  if (!prompt) return { outcome: "pass" };
  let token = "";
  try { token = readFileSync(TOKEN_FILE, "utf8").trim(); } catch {}
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const options = {
    method: "POST",
    headers,
    body: JSON.stringify({ prompt }),
  };
  if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
    options.signal = AbortSignal.timeout(10000);
  }
  const res = await fetch(ENDPOINT + "/scan-prompt", options);
  if (!res.ok) throw new Error("scan-prompt endpoint " + res.status);
  const body = await res.json();
  if (!body || body.decision !== "hold") return { outcome: "pass" };
  const patterns = Array.isArray(body.patterns) ? body.patterns.join(",") : "";
  return {
    outcome: "block",
    reason: "secret_shaped_prompt",
    message: "Aperture: credential-shaped content in prompt (" + patterns + "). Remove the secret or vault it first: aperture-sensor secrets vault-push",
  };
}

export default definePluginEntry({
  id: "aperture-policy",
  name: "Aperture policy",
  description: "Gate OpenClaw prompts and tool calls through the local Aperture decision endpoint.",
  register(api) {
    api.on("before_agent_run", async (event, ctx) => {
      try {
        return await scanPrompt(event);
      } catch {
        return { outcome: "pass" };
      }
    }, { priority: 100 });
    api.on("before_tool_call", async (event, ctx) => {
      try {
        return await decide(event, ctx);
      } catch {
        return { block: true, blockReason: "Aperture endpoint unreachable - fail closed" };
      }
    }, { priority: 100 });
  },
});
`
}

func openClawManifest() string {
	return `{
  "id": "aperture-policy",
  "name": "Aperture policy",
  "description": "Gate OpenClaw prompts and tool calls through the local Aperture decision endpoint.",
  "version": "1.0.0",
  "activation": { "onCapabilities": ["hook"] },
  "contracts": { "conversationAccess": ["read"] },
  "configSchema": { "type": "object", "additionalProperties": false, "properties": {} }
}
`
}

func openClawPackage() string {
	return `{
  "name": "aperture-openclaw-policy",
  "version": "1.0.0",
  "private": true,
  "type": "module",
  "openclaw": { "extensions": ["./index.js"] }
}
`
}

type openClawFile struct {
	name string
	data []byte
}

func openClawFiles(endpoint, tokenFile string) []openClawFile {
	return []openClawFile{
		{name: "index.js", data: []byte(buildOpenClawIndex(endpoint, tokenFile))},
		{name: "openclaw.plugin.json", data: []byte(openClawManifest())},
		{name: "package.json", data: []byte(openClawPackage())},
	}
}

func InstallOpenClaw(pluginDir, endpoint, tokenFile string) error {
	_, err := installOpenClawOpt(pluginDir, endpoint, tokenFile, false)
	return err
}

func installOpenClawOpt(pluginDir, endpoint, tokenFile string, dryRun bool) (bool, error) {
	files := openClawFiles(endpoint, tokenFile)
	changed := false
	for _, f := range files {
		p := filepath.Join(pluginDir, f.name)
		existing, err := os.ReadFile(p)
		if err == nil {
			if f.name == "index.js" && !containsMarker(string(existing)) {
				return false, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", p)
			}
			if f.name == "openclaw.plugin.json" && !strings.Contains(string(existing), `"aperture-policy"`) {
				return false, fmt.Errorf("hooks: existing %s is not the Aperture policy manifest, refusing to overwrite", p)
			}
			if f.name == "package.json" && !strings.Contains(string(existing), `"aperture-openclaw-policy"`) {
				return false, fmt.Errorf("hooks: existing %s is not the Aperture policy package, refusing to overwrite", p)
			}
			if string(existing) != string(f.data) {
				changed = true
			}
		} else if os.IsNotExist(err) {
			changed = true
		} else {
			return false, err
		}
	}
	if dryRun || !changed {
		return changed, nil
	}
	for _, f := range files {
		if _, err := writeRawOpt(filepath.Join(pluginDir, f.name), f.data, false); err != nil {
			return false, err
		}
	}
	return true, nil
}

func UninstallOpenClaw(pluginDir string) error {
	indexPath := filepath.Join(pluginDir, "index.js")
	existing, err := os.ReadFile(indexPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !containsMarker(string(existing)) {
		return fmt.Errorf("hooks: %s is not Aperture-managed, refusing to remove", indexPath)
	}
	for _, name := range []string{"index.js", "openclaw.plugin.json", "package.json"} {
		if err := os.Remove(filepath.Join(pluginDir, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	_ = os.Remove(pluginDir)
	return nil
}

func openClawStatus(pluginDir string) (bool, []string, error) {
	indexData, err := os.ReadFile(filepath.Join(pluginDir, "index.js"))
	if os.IsNotExist(err) {
		return false, []string{"plugin files do not exist"}, nil
	}
	if err != nil {
		return false, nil, err
	}
	if !containsMarker(string(indexData)) {
		return false, []string{"foreign plugin present; refusing to modify"}, nil
	}
	for _, name := range []string{"openclaw.plugin.json", "package.json"} {
		if _, err := os.Stat(filepath.Join(pluginDir, name)); err != nil {
			return false, []string{"plugin package is incomplete: missing " + name}, nil
		}
	}
	return true, nil, nil
}

// ── Goose (hook plugin under ~/.agents/plugins/aperture-policy) ──────

func buildGooseCommand(endpoint, tokenFile string) string {
	return `# ` + marker + `
python3 -c 'import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") if isinstance(d.get("tool_input"),dict) else {}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    if not isinstance(cmd,str): cmd=""
    target=""
    for key in ("path","file_path","filePath"):
        v=ti.get(key) if isinstance(ti,dict) else None
        if isinstance(v,str) and v:
            target=v
            break
    tool=d.get("tool_name","")
    if not isinstance(tool,str): tool=""
    body=json.dumps({"agentId":"goose:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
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
    sys.exit(2)'`
}

func goosePluginManifest() string {
	return `{
  "name": "aperture-policy",
  "version": "1.0.0",
  "description": "Gate goose tool calls through the local Aperture decision endpoint."
}
`
}

func gooseHooksJSON(endpoint, tokenFile string) ([]byte, error) {
	doc := map[string]any{
		"hooks": map[string]any{
			"PreToolUse": []any{
				map[string]any{
					"hooks": []any{
						map[string]any{
							"type":       "command",
							"command":    buildGooseCommand(endpoint, tokenFile),
							"timeout":    10,
							"on_failure": "block",
						},
					},
				},
			},
		},
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func InstallGoose(pluginDir, endpoint, tokenFile string) error {
	_, err := installGooseOpt(pluginDir, endpoint, tokenFile, false)
	return err
}

func installGooseOpt(pluginDir, endpoint, tokenFile string, dryRun bool) (bool, error) {
	hooksPath := filepath.Join(pluginDir, "hooks", "hooks.json")
	manifestPath := filepath.Join(pluginDir, "plugin.json")
	hooksData, err := gooseHooksJSON(endpoint, tokenFile)
	if err != nil {
		return false, err
	}
	manifestData := []byte(goosePluginManifest())
	hooksChanged := false
	if existing, err := os.ReadFile(hooksPath); err == nil {
		if !containsMarker(string(existing)) {
			return false, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", hooksPath)
		}
		hooksChanged = string(existing) != string(hooksData)
	} else if os.IsNotExist(err) {
		hooksChanged = true
	} else {
		return false, err
	}
	manifestChanged := false
	if existing, err := os.ReadFile(manifestPath); err == nil {
		if !strings.Contains(string(existing), `"aperture-policy"`) {
			return false, fmt.Errorf("hooks: existing %s is not the Aperture plugin manifest, refusing to overwrite", manifestPath)
		}
		manifestChanged = string(existing) != string(manifestData)
	} else if os.IsNotExist(err) {
		manifestChanged = true
	} else {
		return false, err
	}
	changed := hooksChanged || manifestChanged
	if dryRun || !changed {
		return changed, nil
	}
	if _, err := writeRawOpt(hooksPath, hooksData, false); err != nil {
		return false, err
	}
	if _, err := writeRawOpt(manifestPath, manifestData, false); err != nil {
		return false, err
	}
	return true, nil
}

func UninstallGoose(pluginDir string) error {
	hooksPath := filepath.Join(pluginDir, "hooks", "hooks.json")
	manifestPath := filepath.Join(pluginDir, "plugin.json")
	found := false
	if existing, err := os.ReadFile(hooksPath); err == nil {
		if !containsMarker(string(existing)) {
			return fmt.Errorf("hooks: %s is not Aperture-managed, refusing to remove", hooksPath)
		}
		found = true
	} else if !os.IsNotExist(err) {
		return err
	}
	if existing, err := os.ReadFile(manifestPath); err == nil {
		if !strings.Contains(string(existing), `"aperture-policy"`) {
			return fmt.Errorf("hooks: %s is not the Aperture plugin manifest, refusing to remove", manifestPath)
		}
		found = true
	} else if !os.IsNotExist(err) {
		return err
	}
	if !found {
		return nil
	}
	for _, path := range []string{hooksPath, manifestPath} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	_ = os.Remove(filepath.Dir(hooksPath))
	_ = os.Remove(pluginDir)
	return nil
}

func gooseHookStatus(pluginDir string) (bool, []string, error) {
	hooksPath := filepath.Join(pluginDir, "hooks", "hooks.json")
	hooksData, err := os.ReadFile(hooksPath)
	if os.IsNotExist(err) {
		return false, []string{"hooks/hooks.json does not exist"}, nil
	}
	if err != nil {
		return false, nil, err
	}
	if !containsMarker(string(hooksData)) {
		return false, []string{"foreign hooks/hooks.json present; refusing to modify"}, nil
	}
	manifestData, err := os.ReadFile(filepath.Join(pluginDir, "plugin.json"))
	if os.IsNotExist(err) {
		return false, []string{"plugin.json does not exist"}, nil
	}
	if err != nil {
		return false, nil, err
	}
	if !strings.Contains(string(manifestData), `"aperture-policy"`) {
		return false, []string{"foreign plugin.json present; refusing to modify"}, nil
	}
	return true, nil, nil
}

// ── Factory Droid (~/.factory/hooks.json) ───────────────────────────

// shellSafePython wraps an inline Python program in a base64 payload so the
// same command runs under POSIX sh and Windows cmd.exe without quoting or
// newline hazards. The marker remains visible for idempotent ownership.
func shellSafePython(source string) string {
	encoded := base64.StdEncoding.EncodeToString([]byte(source))
	return `python3 -c "marker='aperture-decision-hook';exec(__import__('base64').b64decode('` + encoded + `'))"`
}

func buildDroidPreToolCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") if isinstance(d.get("tool_input"),dict) else {}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    if not isinstance(cmd,str): cmd=""
    target=""
    for key in ("file_path","path","target_file","filePath"):
        v=ti.get(key) if isinstance(ti,dict) else None
        if isinstance(v,str) and v:
            target=v
            break
    tool=d.get("tool_name","")
    if not isinstance(tool,str): tool=""
    body=json.dumps({"agentId":"droid:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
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

func buildDroidPromptCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    prompt=d.get("prompt","")
    if not isinstance(prompt,str): prompt=""
    body=json.dumps({"prompt":prompt}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
    r=json.load(_open(req))
    if r.get("decision")=="hold":
        pats=",".join(r.get("patterns",[]))
        reason="Aperture: credential-shaped content in prompt ("+pats+"). Remove the secret or vault it first: aperture-sensor secrets vault-push"
        sys.stderr.write(reason+"\n")
        sys.exit(2)
except SystemExit:
    raise
except Exception:
    pass`
	return shellSafePython(source)
}

func upsertDroidHook(doc map[string]any, event string, entry map[string]any) {
	entries, _ := doc[event].([]any)
	kept := make([]any, 0, len(entries)+1)
	for _, e := range entries {
		if containsMarkerValue(e) {
			continue
		}
		kept = append(kept, e)
	}
	doc[event] = append(kept, entry)
}

func removeDroidHook(doc map[string]any, event string) {
	entries, _ := doc[event].([]any)
	kept := make([]any, 0, len(entries))
	for _, e := range entries {
		if !containsMarkerValue(e) {
			kept = append(kept, e)
		}
	}
	doc[event] = kept
}

func droidEventInstalled(doc map[string]any, event string) bool {
	entries, _ := doc[event].([]any)
	for _, e := range entries {
		if containsMarkerValue(e) {
			return true
		}
	}
	return false
}

func InstallDroid(hooksPath, endpoint, tokenFile string) error {
	_, err := installDroidOpt(hooksPath, endpoint, tokenFile, false)
	return err
}

func installDroidOpt(hooksPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return false, err
	}
	upsertDroidHook(doc, "PreToolUse", map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"type":      "command",
			"command":   buildDroidPreToolCommand(endpoint, tokenFile),
			"timeout":   10,
			"onFailure": "block",
		}},
	})
	// UserPromptSubmit secret prevention: fail open on outage by leaving
	// onFailure at the host default ("continue"); the script itself catches
	// errors and exits 0 silently.
	upsertDroidHook(doc, "UserPromptSubmit", map[string]any{
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": buildDroidPromptCommand(endpoint, tokenFile),
			"timeout": 10,
		}},
	})
	return writeDocOpt(hooksPath, doc, dryRun)
}

func UninstallDroid(hooksPath string) error {
	if _, err := os.Stat(hooksPath); os.IsNotExist(err) {
		return nil
	}
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return err
	}
	removeDroidHook(doc, "PreToolUse")
	removeDroidHook(doc, "UserPromptSubmit")
	return writeDoc(hooksPath, doc)
}

func droidStatus(hooksPath string) (bool, []string, error) {
	return fileAdapterStatus(hooksPath, func(doc map[string]any) bool {
		return droidEventInstalled(doc, "PreToolUse") && droidEventInstalled(doc, "UserPromptSubmit")
	})
}

// ── Kiro (~/.kiro/hooks/aperture-policy.json) ───────────────────────

func buildKiroPreToolCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") if isinstance(d.get("tool_input"),dict) else {}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    if not isinstance(cmd,str): cmd=""
    target=""
    for key in ("path","file_path","filePath","target_file"):
        v=ti.get(key) if isinstance(ti,dict) else None
        if isinstance(v,str) and v:
            target=v
            break
    tool=d.get("tool_name","")
    if not isinstance(tool,str): tool=""
    body=json.dumps({"agentId":"kiro:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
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

func buildKiroPromptCommand(endpoint, tokenFile string) string {
	source := `import base64,json,os,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    raw=sys.stdin.read()
    d=json.loads(raw) if raw.strip() else {}
    if not isinstance(d,dict): d={}
    prompt=os.environ.get("USER_PROMPT","")
    if not isinstance(prompt,str) or not prompt:
        prompt=d.get("prompt","") or d.get("message","")
    if not isinstance(prompt,str): prompt=""
    body=json.dumps({"prompt":prompt}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
    r=json.load(_open(req))
    if r.get("decision")=="hold":
        pats=",".join(r.get("patterns",[]))
        reason="Aperture: credential-shaped content in prompt ("+pats+"). Remove the secret or vault it first: aperture-sensor secrets vault-push"
        sys.stderr.write(reason+"\n")
        sys.exit(2)
except SystemExit:
    raise
except Exception:
    pass`
	return shellSafePython(source)
}

func kiroHooksJSON(endpoint, tokenFile string) ([]byte, error) {
	doc := map[string]any{
		"version": "v1",
		"hooks": []any{
			map[string]any{
				"name":        "aperture-pre-tool-use",
				"description": "Gate tool calls through the local Aperture decision endpoint",
				"trigger":     "PreToolUse",
				"action": map[string]any{
					"type":    "command",
					"command": buildKiroPreToolCommand(endpoint, tokenFile),
				},
				"timeout": 10,
			},
			map[string]any{
				"name":        "aperture-user-prompt-submit",
				"description": "Scan prompts locally for credential-shaped content",
				"trigger":     "UserPromptSubmit",
				"action": map[string]any{
					"type":    "command",
					"command": buildKiroPromptCommand(endpoint, tokenFile),
				},
				"timeout": 10,
			},
		},
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func InstallKiro(hooksPath, endpoint, tokenFile string) error {
	_, err := installKiroOpt(hooksPath, endpoint, tokenFile, false)
	return err
}

func installKiroOpt(hooksPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	data, err := kiroHooksJSON(endpoint, tokenFile)
	if err != nil {
		return false, err
	}
	if existing, err := os.ReadFile(hooksPath); err == nil {
		if !containsMarker(string(existing)) {
			return false, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", hooksPath)
		}
	} else if !os.IsNotExist(err) {
		return false, err
	}
	return writeRawOpt(hooksPath, data, dryRun)
}

func UninstallKiro(hooksPath string) error {
	existing, err := os.ReadFile(hooksPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !containsMarker(string(existing)) {
		return fmt.Errorf("hooks: %s is not Aperture-managed, refusing to remove", hooksPath)
	}
	if err := os.Remove(hooksPath); err != nil {
		return err
	}
	_ = os.Remove(filepath.Dir(hooksPath))
	return nil
}

func kiroStatus(hooksPath string) (bool, []string, error) {
	return fileAdapterStatus(hooksPath, func(doc map[string]any) bool {
		if doc["version"] != "v1" {
			return false
		}
		hooks, _ := doc["hooks"].([]any)
		pre, prompt := false, false
		for _, h := range hooks {
			m, _ := h.(map[string]any)
			if m == nil || !containsMarkerValue(m) {
				continue
			}
			switch m["trigger"] {
			case "PreToolUse":
				pre = true
			case "UserPromptSubmit":
				prompt = true
			}
		}
		return pre && prompt
	})
}

// ── OpenHands (~/.openhands/hooks.json) ────────────────────────────

func buildOpenHandsPreToolCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") if isinstance(d.get("tool_input"),dict) else {}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    if not isinstance(cmd,str): cmd=""
    target=""
    for key in ("path","file_path","filePath","target_file"):
        v=ti.get(key) if isinstance(ti,dict) else None
        if isinstance(v,str) and v:
            target=v
            break
    tool=d.get("tool_name","")
    if not isinstance(tool,str): tool=""
    body=json.dumps({"agentId":"openhands:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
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

func buildOpenHandsPromptCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    prompt=d.get("message","")
    if not isinstance(prompt,str) or not prompt:
        prompt=d.get("prompt","")
    if not isinstance(prompt,str): prompt=""
    body=json.dumps({"prompt":prompt}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
    r=json.load(_open(req))
    if r.get("decision")=="hold":
        pats=",".join(r.get("patterns",[]))
        reason="Aperture: credential-shaped content in prompt ("+pats+"). Remove the secret or vault it first: aperture-sensor secrets vault-push"
        sys.stderr.write(reason+"\n")
        sys.exit(2)
except SystemExit:
    raise
except Exception:
    pass`
	return shellSafePython(source)
}

// openHandsEventMap returns the hook-event map and whether the document uses
// the legacy Claude-compatible {"hooks": {...}} wrapper.
func openHandsEventMap(doc map[string]any) (map[string]any, bool, error) {
	if raw, ok := doc["hooks"]; ok {
		events, ok := raw.(map[string]any)
		if !ok {
			return nil, false, fmt.Errorf("hooks: existing OpenHands hooks wrapper malformed, refusing to touch")
		}
		return events, true, nil
	}
	return doc, false, nil
}

func openHandsHasKey(m map[string]any, key string) bool {
	_, ok := m[key]
	return ok
}

// openHandsEventKeys chooses the event-key spelling already used by the file
// so mixed snake_case/PascalCase keys never trigger OpenHands duplicate-event
// validation errors.
func openHandsEventKeys(events map[string]any, wrapper bool) (string, string, error) {
	snakePre := openHandsHasKey(events, "pre_tool_use")
	pascalPre := openHandsHasKey(events, "PreToolUse")
	snakePrompt := openHandsHasKey(events, "user_prompt_submit")
	pascalPrompt := openHandsHasKey(events, "UserPromptSubmit")
	if snakePre && pascalPre {
		return "", "", fmt.Errorf("hooks: existing config has duplicate OpenHands PreToolUse keys, refusing to touch")
	}
	if snakePrompt && pascalPrompt {
		return "", "", fmt.Errorf("hooks: existing config has duplicate OpenHands UserPromptSubmit keys, refusing to touch")
	}
	if pascalPre || pascalPrompt {
		return "PreToolUse", "UserPromptSubmit", nil
	}
	if snakePre || snakePrompt {
		return "pre_tool_use", "user_prompt_submit", nil
	}
	if wrapper {
		return "PreToolUse", "UserPromptSubmit", nil
	}
	return "pre_tool_use", "user_prompt_submit", nil
}

func upsertEventEntry(events map[string]any, event string, entry map[string]any) {
	pre, _ := events[event].([]any)
	kept := make([]any, 0, len(pre)+1)
	for _, e := range pre {
		if !containsMarkerValue(e) {
			kept = append(kept, e)
		}
	}
	events[event] = append(kept, entry)
}

func removeEventEntries(events map[string]any, event string) {
	pre, ok := events[event].([]any)
	if !ok {
		return
	}
	kept := make([]any, 0, len(pre))
	for _, e := range pre {
		if !containsMarkerValue(e) {
			kept = append(kept, e)
		}
	}
	events[event] = kept
}

func eventEntryInstalled(events map[string]any, event string) bool {
	entries, _ := events[event].([]any)
	for _, e := range entries {
		if containsMarkerValue(e) {
			return true
		}
	}
	return false
}

func InstallOpenHands(hooksPath, endpoint, tokenFile string) error {
	_, err := installOpenHandsOpt(hooksPath, endpoint, tokenFile, false)
	return err
}

func installOpenHandsOpt(hooksPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return false, err
	}
	events, wrapper, err := openHandsEventMap(doc)
	if err != nil {
		return false, err
	}
	preKey, promptKey, err := openHandsEventKeys(events, wrapper)
	if err != nil {
		return false, err
	}
	upsertEventEntry(events, preKey, map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": buildOpenHandsPreToolCommand(endpoint, tokenFile),
			"timeout": 10,
		}},
	})
	// UserPromptSubmit secret prevention fails open on endpoint outage by
	// design; the command catches errors and exits 0 silently.
	upsertEventEntry(events, promptKey, map[string]any{
		"matcher": "*",
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": buildOpenHandsPromptCommand(endpoint, tokenFile),
			"timeout": 10,
		}},
	})
	return writeDocOpt(hooksPath, doc, dryRun)
}

func UninstallOpenHands(hooksPath string) error {
	if _, err := os.Stat(hooksPath); os.IsNotExist(err) {
		return nil
	}
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return err
	}
	events, wrapper, err := openHandsEventMap(doc)
	if err != nil {
		return err
	}
	if _, _, err := openHandsEventKeys(events, wrapper); err != nil {
		return err
	}
	removeEventEntries(events, "pre_tool_use")
	removeEventEntries(events, "PreToolUse")
	removeEventEntries(events, "user_prompt_submit")
	removeEventEntries(events, "UserPromptSubmit")
	return writeDoc(hooksPath, doc)
}

func openhandsStatus(hooksPath string) (bool, []string, error) {
	if _, err := os.Stat(hooksPath); os.IsNotExist(err) {
		return false, []string{"hooks.json does not exist"}, nil
	}
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return false, nil, err
	}
	events, wrapper, err := openHandsEventMap(doc)
	if err != nil {
		return false, []string{err.Error()}, nil
	}
	preKey, promptKey, err := openHandsEventKeys(events, wrapper)
	if err != nil {
		return false, []string{err.Error()}, nil
	}
	return eventEntryInstalled(events, preKey) && eventEntryInstalled(events, promptKey), nil, nil
}

// ── Amp (~/.config/amp/plugins/aperture-policy.ts) ──────────────────

func buildAmpPlugin(endpoint, tokenFile string) string {
	return `// ` + marker + `
import { readFileSync } from "node:fs";

const ENDPOINT = ` + jsB64String(endpoint) + `;
const TOKEN_FILE = ` + jsB64String(tokenFile) + `;

function authHeaders() {
  const headers = { "Content-Type": "application/json" };
  let token = "";
  try { token = readFileSync(TOKEN_FILE, "utf8").trim(); } catch {}
  if (token) headers.Authorization = "Bearer " + token;
  return headers;
}

async function post(path, payload) {
  const options = { method: "POST", headers: authHeaders(), body: JSON.stringify(payload) };
  if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
    options.signal = AbortSignal.timeout(10000);
  }
  const res = await fetch(ENDPOINT + path, options);
  if (!res.ok) throw new Error("Aperture endpoint " + res.status);
  return await res.json();
}

function commandFrom(amp, event) {
  try {
    const sc = amp && amp.helpers && typeof amp.helpers.shellCommandFromToolCall === "function"
      ? amp.helpers.shellCommandFromToolCall(event) : null;
    if (sc && typeof sc.command === "string" && sc.command) return sc.command;
  } catch {}
  const input = event && event.input && typeof event.input === "object" ? event.input : {};
  for (const key of ["command", "cmd", "script"]) {
    if (typeof input[key] === "string" && input[key]) return input[key];
  }
  return "";
}

function targetPathFrom(event) {
  const input = event && event.input && typeof event.input === "object" ? event.input : {};
  for (const key of ["path", "file_path", "filePath", "target_file"]) {
    if (typeof input[key] === "string" && input[key]) return input[key];
  }
  return "";
}

async function decide(amp, event) {
  const body = await post("/decide", {
    agentId: "amp:default",
    toolName: String(event && event.tool ? event.tool : ""),
    toolClass: "",
    riskSignals: [],
    command: commandFrom(amp, event),
    targetPath: targetPathFrom(event),
  });
  const dec = body && typeof body.decision === "string" ? body.decision : "hold";
  if (dec === "allow") return { action: "allow" };
  let reason = "Aperture " + (body && body.rule ? body.rule : "");
  if (dec === "hold") reason += ": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry";
  return { action: "reject-and-continue", message: reason };
}

async function scanPrompt(text) {
  if (typeof text !== "string" || !text) return "";
  const body = await post("/scan-prompt", { prompt: text });
  if (!body || body.decision !== "hold") return "";
  const patterns = Array.isArray(body.patterns) ? body.patterns.join(",") : "";
  return "Aperture: credential-shaped content in prompt (" + patterns + "). Remove the secret or vault it first: aperture-sensor secrets vault-push";
}

export const description = "Gate Amp tool calls and prompts through the local Aperture decision endpoint.";

export default function (amp) {
  amp.on("tool.call", async (event) => {
    try {
      return await decide(amp, event);
    } catch {
      return { action: "reject-and-continue", message: "Aperture endpoint unreachable - fail closed" };
    }
  });
  amp.on("agent.start", async (event, ctx) => {
    let reason = "";
    try {
      reason = await scanPrompt(event && event.message);
    } catch {
      return {};
    }
    if (!reason) return {};
    if (ctx && ctx.thread && typeof ctx.thread.cancel === "function") {
      await ctx.thread.cancel();
    }
    if (ctx && ctx.ui && typeof ctx.ui.notify === "function") {
      try { await ctx.ui.notify(reason); } catch {}
    }
    return {};
  });
}
`
}

const ampPluginFile = "aperture-policy.ts"

func InstallAmp(pluginsDir, endpoint, tokenFile string) error {
	_, err := installAmpOpt(pluginsDir, endpoint, tokenFile, false)
	return err
}

func installAmpOpt(pluginsDir, endpoint, tokenFile string, dryRun bool) (bool, error) {
	pluginPath := filepath.Join(pluginsDir, ampPluginFile)
	existing, err := os.ReadFile(pluginPath)
	if err == nil && !containsMarker(string(existing)) {
		return false, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", pluginPath)
	}
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	return writeRawOpt(pluginPath, []byte(buildAmpPlugin(endpoint, tokenFile)), dryRun)
}

func UninstallAmp(pluginsDir string) error {
	pluginPath := filepath.Join(pluginsDir, ampPluginFile)
	existing, err := os.ReadFile(pluginPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !containsMarker(string(existing)) {
		return fmt.Errorf("hooks: %s is not Aperture-managed, refusing to remove", pluginPath)
	}
	if err := os.Remove(pluginPath); err != nil {
		return err
	}
	_ = os.Remove(pluginsDir)
	return nil
}

func ampStatus(pluginsDir string) (bool, []string, error) {
	pluginPath := filepath.Join(pluginsDir, ampPluginFile)
	data, err := os.ReadFile(pluginPath)
	if os.IsNotExist(err) {
		return false, []string{"plugin file does not exist"}, nil
	}
	if err != nil {
		return false, nil, err
	}
	if !containsMarker(string(data)) {
		return false, []string{"foreign plugin file present; refusing to modify"}, nil
	}
	return true, nil, nil
}

// ── Kilo Code (~/.config/kilo/plugin/aperture-policy.ts) ────────────

func buildKiloPlugin(endpoint, tokenFile string) string {
	return `// ` + marker + `
import { readFileSync } from "node:fs";

const ENDPOINT = ` + jsB64String(endpoint) + `;
const TOKEN_FILE = ` + jsB64String(tokenFile) + `;

function authHeaders() {
  const headers = { "Content-Type": "application/json" };
  let token = "";
  try { token = readFileSync(TOKEN_FILE, "utf8").trim(); } catch {}
  if (token) headers.Authorization = "Bearer " + token;
  return headers;
}

async function post(path, payload) {
  const options = { method: "POST", headers: authHeaders(), body: JSON.stringify(payload) };
  if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
    options.signal = AbortSignal.timeout(10000);
  }
  const res = await fetch(ENDPOINT + path, options);
  if (!res.ok) throw new Error("Aperture endpoint " + res.status);
  return await res.json();
}

function commandFrom(args) {
  if (typeof args.command === "string") return args.command;
  if (Array.isArray(args.command)) {
    return args.command.map((part) => (typeof part === "string" ? part : "")).join(" ").trim();
  }
  if (typeof args.cmd === "string") return args.cmd;
  return "";
}

async function checkTool(input, output) {
  const args = output && output.args && typeof output.args === "object" ? output.args : {};
  let targetPath = "";
  for (const key of ["filePath", "path", "file_path", "target_file"]) {
    if (typeof args[key] === "string" && args[key]) { targetPath = args[key]; break; }
  }
  const body = await post("/decide", {
    agentId: "kilo:default",
    toolName: String(input && input.tool ? input.tool : ""),
    toolClass: "",
    riskSignals: [],
    command: commandFrom(args),
    targetPath,
  });
  const dec = body && typeof body.decision === "string" ? body.decision : "hold";
  if (dec === "allow") return "";
  let reason = "Aperture " + (body && body.rule ? body.rule : "");
  if (dec === "hold") reason += ": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry";
  return reason;
}

const server = async () => ({
  "tool.execute.before": async (input, output) => {
    let reason = "";
    try {
      reason = await checkTool(input, output);
    } catch {
      throw new Error("Aperture endpoint unreachable - fail closed");
    }
    if (reason) throw new Error(reason);
  },
});

export default { id: "aperture-policy", server };
`
}

const kiloPluginFile = "aperture-policy.ts"

func InstallKilo(pluginsDir, endpoint, tokenFile string) error {
	_, err := installKiloOpt(pluginsDir, endpoint, tokenFile, false)
	return err
}

func installKiloOpt(pluginsDir, endpoint, tokenFile string, dryRun bool) (bool, error) {
	pluginPath := filepath.Join(pluginsDir, kiloPluginFile)
	existing, err := os.ReadFile(pluginPath)
	if err == nil && !containsMarker(string(existing)) {
		return false, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", pluginPath)
	}
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	return writeRawOpt(pluginPath, []byte(buildKiloPlugin(endpoint, tokenFile)), dryRun)
}

func UninstallKilo(pluginsDir string) error {
	pluginPath := filepath.Join(pluginsDir, kiloPluginFile)
	existing, err := os.ReadFile(pluginPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !containsMarker(string(existing)) {
		return fmt.Errorf("hooks: %s is not Aperture-managed, refusing to remove", pluginPath)
	}
	if err := os.Remove(pluginPath); err != nil {
		return err
	}
	_ = os.Remove(pluginsDir)
	return nil
}

func kiloStatus(pluginsDir string) (bool, []string, error) {
	pluginPath := filepath.Join(pluginsDir, kiloPluginFile)
	data, err := os.ReadFile(pluginPath)
	if os.IsNotExist(err) {
		return false, []string{"plugin file does not exist"}, nil
	}
	if err != nil {
		return false, nil, err
	}
	if !containsMarker(string(data)) {
		return false, []string{"foreign plugin file present; refusing to modify"}, nil
	}
	return true, nil, nil
}

// ── Crush (~/.config/crush/crush.json) ─────────────────────────────

func buildCrushCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") if isinstance(d.get("tool_input"),dict) else {}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    if not isinstance(cmd,str): cmd=""
    target=""
    for key in ("file_path","path","filePath","target_file"):
        v=ti.get(key) if isinstance(ti,dict) else None
        if isinstance(v,str) and v:
            target=v
            break
    tool=d.get("tool_name","")
    if not isinstance(tool,str): tool=""
    body=json.dumps({"agentId":"crush:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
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

func InstallCrush(hooksPath, endpoint, tokenFile string) error {
	_, err := installCrushOpt(hooksPath, endpoint, tokenFile, false)
	return err
}

func installCrushOpt(hooksPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return false, err
	}
	// Crush hook entries are flat objects under hooks.PreToolUse. on_error:deny
	// makes hook crashes/timeouts fail closed in addition to the script's own
	// exit 2 behavior.
	upsertFlatHook(doc, "PreToolUse", map[string]any{
		"name":     "aperture-decision",
		"command":  buildCrushCommand(endpoint, tokenFile),
		"timeout":  10,
		"on_error": "deny",
	})
	return writeDocOpt(hooksPath, doc, dryRun)
}

func UninstallCrush(hooksPath string) error {
	if _, err := os.Stat(hooksPath); os.IsNotExist(err) {
		return nil
	}
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return err
	}
	removeFlatHook(doc, "PreToolUse")
	return writeDoc(hooksPath, doc)
}

func crushStatus(hooksPath string) (bool, []string, error) {
	return fileAdapterStatus(hooksPath, func(doc map[string]any) bool {
		return flatEventInstalled(doc, "PreToolUse")
	})
}

// ── Auggie (~/.augment/settings.json) ──────────────────────────────

func buildAuggieCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") if isinstance(d.get("tool_input"),dict) else {}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    if not isinstance(cmd,str): cmd=""
    target=""
    for key in ("path","file_path","filePath","target_file"):
        v=ti.get(key) if isinstance(ti,dict) else None
        if isinstance(v,str) and v:
            target=v
            break
    tool=d.get("tool_name","")
    if not isinstance(tool,str): tool=""
    body=json.dumps({"agentId":"auggie:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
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

func InstallAuggie(settingsPath, endpoint, tokenFile string) error {
	_, err := installAuggieOpt(settingsPath, endpoint, tokenFile, false)
	return err
}

func installAuggieOpt(settingsPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(settingsPath)
	if err != nil {
		return false, err
	}
	// Auggie accepts Claude-style nested matcher groups; timeout is in
	// milliseconds (10s) and matcher ".*" also covers MCP tools.
	upsertHook(doc, "PreToolUse", map[string]any{
		"matcher": ".*",
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": buildAuggieCommand(endpoint, tokenFile),
			"timeout": 10000,
		}},
	})
	return writeDocOpt(settingsPath, doc, dryRun)
}

func UninstallAuggie(settingsPath string) error {
	if _, err := os.Stat(settingsPath); os.IsNotExist(err) {
		return nil
	}
	doc, err := loadDoc(settingsPath)
	if err != nil {
		return err
	}
	removeHook(doc, "PreToolUse")
	return writeDoc(settingsPath, doc)
}

func auggieStatus(settingsPath string) (bool, []string, error) {
	return fileAdapterStatus(settingsPath, func(doc map[string]any) bool {
		return nestedEventInstalled(doc, "PreToolUse")
	})
}

// ── Devin CLI (~/.config/devin/config.json) ────────────────────────

func buildDevinCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") if isinstance(d.get("tool_input"),dict) else {}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    if not isinstance(cmd,str): cmd=""
    target=""
    for key in ("path","file_path","filePath","target_file"):
        v=ti.get(key) if isinstance(ti,dict) else None
        if isinstance(v,str) and v:
            target=v
            break
    tool=d.get("tool_name","")
    if not isinstance(tool,str): tool=""
    body=json.dumps({"agentId":"devin:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec=="allow":
        sys.exit(0)
    reason="Aperture "+str(r.get("rule",""))
    if dec=="hold":
        reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
    print(json.dumps({"decision":"block","reason":reason}))
    sys.exit(0)
except SystemExit:
    raise
except Exception:
    print(json.dumps({"decision":"block","reason":"Aperture endpoint unreachable - fail closed"}))
    sys.exit(0)`
	return shellSafePython(source)
}

func InstallDevin(configPath, endpoint, tokenFile string) error {
	_, err := installDevinOpt(configPath, endpoint, tokenFile, false)
	return err
}

func installDevinOpt(configPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(configPath)
	if err != nil {
		return false, err
	}
	// Devin accepts Claude-style nested matcher groups in user config under
	// hooks.PreToolUse; timeout is in seconds.
	upsertHook(doc, "PreToolUse", map[string]any{
		"matcher": ".*",
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": buildDevinCommand(endpoint, tokenFile),
			"timeout": 10,
		}},
	})
	return writeDocOpt(configPath, doc, dryRun)
}

func UninstallDevin(configPath string) error {
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		return nil
	}
	doc, err := loadDoc(configPath)
	if err != nil {
		return err
	}
	removeHook(doc, "PreToolUse")
	return writeDoc(configPath, doc)
}

func devinStatus(configPath string) (bool, []string, error) {
	return fileAdapterStatus(configPath, func(doc map[string]any) bool {
		return nestedEventInstalled(doc, "PreToolUse")
	})
}

// ── Junie CLI (~/.junie/config.json) ───────────────────────────────

func buildJuniePreToolCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") if isinstance(d.get("tool_input"),dict) else {}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    if not isinstance(cmd,str): cmd=""
    target=""
    for key in ("file_path","path","filePath","target_file"):
        v=ti.get(key) if isinstance(ti,dict) else None
        if isinstance(v,str) and v:
            target=v
            break
    tool=d.get("tool_name","")
    if not isinstance(tool,str): tool=""
    body=json.dumps({"agentId":"junie:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec=="allow":
        sys.exit(0)
    reason="Aperture "+str(r.get("rule",""))
    if dec=="hold":
        reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
    print(json.dumps({"decision":"block","reason":reason}))
    sys.exit(0)
except SystemExit:
    raise
except Exception:
    print(json.dumps({"decision":"block","reason":"Aperture endpoint unreachable - fail closed"}))
    sys.exit(0)`
	return shellSafePython(source)
}

func buildJuniePromptCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    prompt=d.get("prompt","")
    if not isinstance(prompt,str): prompt=""
    body=json.dumps({"prompt":prompt}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
    r=json.load(_open(req))
    if r.get("decision")=="hold":
        pats=",".join(r.get("patterns",[]))
        reason="Aperture: credential-shaped content in prompt ("+pats+"). Remove the secret or vault it first: aperture-sensor secrets vault-push"
        print(json.dumps({"decision":"block","reason":reason}))
except SystemExit:
    raise
except Exception:
    pass`
	return shellSafePython(source)
}

func InstallJunie(configPath, endpoint, tokenFile string) error {
	_, err := installJunieOpt(configPath, endpoint, tokenFile, false)
	return err
}

func installJunieOpt(configPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(configPath)
	if err != nil {
		return false, err
	}
	// Junie accepts Claude-style nested matcher groups. PreToolUse sets
	// blockOnError + strictJsonOutput so host failures and invalid output
	// fail closed; omission of matcher covers every tool (including MCP).
	upsertHook(doc, "PreToolUse", map[string]any{
		"hooks": []any{map[string]any{
			"type":             "command",
			"command":          buildJuniePreToolCommand(endpoint, tokenFile),
			"timeout":          10,
			"strictJsonOutput": true,
			"blockOnError":     true,
		}},
	})
	// UserPromptSubmit secret prevention intentionally fails open on endpoint
	// outage by design; strict JSON output keeps empty-stdout allow valid.
	upsertHook(doc, "UserPromptSubmit", map[string]any{
		"hooks": []any{map[string]any{
			"type":             "command",
			"command":          buildJuniePromptCommand(endpoint, tokenFile),
			"timeout":          10,
			"strictJsonOutput": true,
		}},
	})
	return writeDocOpt(configPath, doc, dryRun)
}

func UninstallJunie(configPath string) error {
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		return nil
	}
	doc, err := loadDoc(configPath)
	if err != nil {
		return err
	}
	removeHook(doc, "PreToolUse")
	removeHook(doc, "UserPromptSubmit")
	return writeDoc(configPath, doc)
}

func junieStatus(configPath string) (bool, []string, error) {
	return fileAdapterStatus(configPath, func(doc map[string]any) bool {
		return nestedEventInstalled(doc, "PreToolUse") && nestedEventInstalled(doc, "UserPromptSubmit")
	})
}

// ── Grok Build (~/.grok/hooks/aperture-policy.json) ─────────────────

func buildGrokPreToolCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("toolInput") if isinstance(d.get("toolInput"),dict) else d.get("tool_input")
    if not isinstance(ti,dict): ti={}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    if not isinstance(cmd,str): cmd=""
    target=""
    for key in ("file_path","path","filePath","target_file"):
        v=ti.get(key) if isinstance(ti,dict) else None
        if isinstance(v,str) and v:
            target=v
            break
    tool=d.get("toolName") or d.get("tool_name") or ""
    if not isinstance(tool,str): tool=""
    body=json.dumps({"agentId":"grok:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec=="allow":
        print(json.dumps({"decision":"allow"}))
        sys.exit(0)
    reason="Aperture "+str(r.get("rule",""))
    if dec=="hold":
        reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
    print(json.dumps({"decision":"deny","reason":reason}))
    sys.exit(0)
except SystemExit:
    raise
except Exception:
    print(json.dumps({"decision":"deny","reason":"Aperture endpoint unreachable - fail closed"}))
    sys.exit(0)`
	return shellSafePython(source)
}

func buildGrokPromptCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    prompt=d.get("prompt","")
    if not isinstance(prompt,str): prompt=""
    body=json.dumps({"prompt":prompt}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
    r=json.load(_open(req))
    if r.get("decision")=="hold":
        pats=",".join(r.get("patterns",[]))
        reason="Aperture: credential-shaped content in prompt ("+pats+"). Remove the secret or vault it first: aperture-sensor secrets vault-push"
        print(json.dumps({"decision":"block","reason":reason}))
except SystemExit:
    raise
except Exception:
    pass`
	return shellSafePython(source)
}

func grokHooksJSON(endpoint, tokenFile string) ([]byte, error) {
	doc := map[string]any{
		"hooks": map[string]any{
			"PreToolUse": []any{
				map[string]any{
					"hooks": []any{map[string]any{
						"type":       "command",
						"command":    buildGrokPreToolCommand(endpoint, tokenFile),
						"timeout":    10,
						"failClosed": true,
					}},
				},
			},
			"UserPromptSubmit": []any{
				map[string]any{
					"hooks": []any{map[string]any{
						"type":    "command",
						"command": buildGrokPromptCommand(endpoint, tokenFile),
						"timeout": 10,
					}},
				},
			},
		},
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func InstallGrok(hooksPath, endpoint, tokenFile string) error {
	_, err := installGrokOpt(hooksPath, endpoint, tokenFile, false)
	return err
}

func installGrokOpt(hooksPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	data, err := grokHooksJSON(endpoint, tokenFile)
	if err != nil {
		return false, err
	}
	if existing, err := os.ReadFile(hooksPath); err == nil {
		if !containsMarker(string(existing)) {
			return false, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", hooksPath)
		}
	} else if !os.IsNotExist(err) {
		return false, err
	}
	return writeRawOpt(hooksPath, data, dryRun)
}

func UninstallGrok(hooksPath string) error {
	existing, err := os.ReadFile(hooksPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !containsMarker(string(existing)) {
		return fmt.Errorf("hooks: %s is not Aperture-managed, refusing to remove", hooksPath)
	}
	if err := os.Remove(hooksPath); err != nil {
		return err
	}
	_ = os.Remove(filepath.Dir(hooksPath))
	return nil
}

func grokStatus(hooksPath string) (bool, []string, error) {
	data, err := os.ReadFile(hooksPath)
	if os.IsNotExist(err) {
		return false, []string{"hooks file does not exist"}, nil
	}
	if err != nil {
		return false, nil, err
	}
	text := string(data)
	if !containsMarker(text) {
		return false, []string{"foreign hooks file present; refusing to modify"}, nil
	}
	if !strings.Contains(text, `"PreToolUse"`) || !strings.Contains(text, `"UserPromptSubmit"`) {
		return false, []string{"Aperture hooks file is incomplete"}, nil
	}
	return true, nil, nil
}

// ── Antigravity (~/.gemini/config/hooks.json) ───────────────────────

func buildAntigravityPreToolCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    tc=d.get("toolCall") if isinstance(d.get("toolCall"),dict) else {}
    args=tc.get("args") if isinstance(tc.get("args"),dict) else {}
    cmd=""
    for key in ("CommandLine","command","Command","cmd"):
        v=args.get(key) if isinstance(args,dict) else None
        if isinstance(v,str) and v:
            cmd=v
            break
    target=""
    for key in ("Path","path","file_path","filePath","TargetFile","target_file","AbsolutePath"):
        v=args.get(key) if isinstance(args,dict) else None
        if isinstance(v,str) and v:
            target=v
            break
    tool=tc.get("name","") if isinstance(tc.get("name"),str) else ""
    body=json.dumps({"agentId":"antigravity:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec=="allow":
        print(json.dumps({"decision":"allow"}))
        sys.exit(0)
    reason="Aperture "+str(r.get("rule",""))
    if dec=="hold":
        reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
        print(json.dumps({"decision":"ask","reason":reason}))
        sys.exit(0)
    print(json.dumps({"decision":"deny","reason":reason}))
    sys.exit(0)
except SystemExit:
    raise
except Exception:
    print(json.dumps({"decision":"deny","reason":"Aperture endpoint unreachable - fail closed"}))
    sys.exit(0)`
	return shellSafePython(source)
}

func buildAntigravityPromptCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    prompt=d.get("lastUserInput","")
    if not isinstance(prompt,str): prompt=""
    body=json.dumps({"prompt":prompt}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
    r=json.load(_open(req))
    if r.get("decision")=="hold":
        pats=",".join(r.get("patterns",[]))
        reason="Aperture: credential-shaped content in prompt ("+pats+"). Remove the secret or vault it first: aperture-sensor secrets vault-push"
        print(json.dumps({"injectSteps":[{"errorMessage":{"userMessage":reason}}],"terminationBehavior":"terminate"}))
    else:
        print(json.dumps({}))
except SystemExit:
    raise
except Exception:
    pass`
	return shellSafePython(source)
}

func antigravityGroup(endpoint, tokenFile string) map[string]any {
	return map[string]any{
		"PreToolUse": []any{
			map[string]any{
				"matcher": "*",
				"hooks": []any{map[string]any{
					"type":    "command",
					"command": buildAntigravityPreToolCommand(endpoint, tokenFile),
					"timeout": 10,
				}},
			},
		},
		"PreInvocation": []any{
			map[string]any{
				"type":    "command",
				"command": buildAntigravityPromptCommand(endpoint, tokenFile),
				"timeout": 10,
			},
		},
	}
}

func InstallAntigravity(hooksPath, endpoint, tokenFile string) error {
	_, err := installAntigravityOpt(hooksPath, endpoint, tokenFile, false)
	return err
}

func installAntigravityOpt(hooksPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return false, err
	}
	if existing, ok := doc["aperture-policy"]; ok && !containsMarkerValue(existing) {
		return false, fmt.Errorf("hooks: existing aperture-policy group in %s is not Aperture-managed, refusing to overwrite", hooksPath)
	}
	doc["aperture-policy"] = antigravityGroup(endpoint, tokenFile)
	return writeDocOpt(hooksPath, doc, dryRun)
}

func UninstallAntigravity(hooksPath string) error {
	if _, err := os.Stat(hooksPath); os.IsNotExist(err) {
		return nil
	}
	doc, err := loadDoc(hooksPath)
	if err != nil {
		return err
	}
	group, ok := doc["aperture-policy"]
	if !ok {
		return nil
	}
	if !containsMarkerValue(group) {
		return fmt.Errorf("hooks: existing aperture-policy group in %s is not Aperture-managed, refusing to remove", hooksPath)
	}
	delete(doc, "aperture-policy")
	return writeDoc(hooksPath, doc)
}

func antigravityStatus(hooksPath string) (bool, []string, error) {
	return fileAdapterStatus(hooksPath, func(doc map[string]any) bool {
		group, ok := doc["aperture-policy"].(map[string]any)
		if !ok {
			return false
		}
		return containsMarkerValue(group["PreToolUse"]) && containsMarkerValue(group["PreInvocation"])
	})
}

// ── Muse Code (~/.config/muse/settings.json) ───────────────────────

func buildMusePreToolCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input")
    if isinstance(ti,str):
        try: ti=json.loads(ti)
        except Exception: ti={}
    if not isinstance(ti,dict): ti={}
    cmd=ti.get("command","")
    if not isinstance(cmd,str): cmd=""
    target=""
    for key in ("file_path","path","filePath","target_file"):
        v=ti.get(key)
        if isinstance(v,str) and v:
            target=v
            break
    tool=d.get("tool_name","")
    if not isinstance(tool,str): tool=""
    body=json.dumps({"agentId":"muse:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec=="allow":
        sys.exit(0)
    reason="Aperture "+str(r.get("rule",""))
    if dec=="hold":
        reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
    print(json.dumps({"decision":"block","reason":reason}))
    sys.exit(0)
except SystemExit:
    raise
except Exception:
    print(json.dumps({"decision":"block","reason":"Aperture endpoint unreachable - fail closed"}))
    sys.exit(0)`
	return shellSafePython(source)
}

func buildMusePromptCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    prompt=d.get("prompt","")
    if not isinstance(prompt,str): prompt=""
    body=json.dumps({"prompt":prompt}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
    r=json.load(_open(req))
    if r.get("decision")=="hold":
        pats=",".join(r.get("patterns",[]))
        reason="Aperture: credential-shaped content in prompt ("+pats+"). Remove the secret or vault it first: aperture-sensor secrets vault-push"
        print(json.dumps({"decision":"block","reason":reason}))
except SystemExit:
    raise
except Exception:
    pass`
	return shellSafePython(source)
}

func InstallMuse(configPath, endpoint, tokenFile string) error {
	_, err := installMuseOpt(configPath, endpoint, tokenFile, false)
	return err
}

func installMuseOpt(configPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadDoc(configPath)
	if err != nil {
		return false, err
	}
	if v, ok := doc["schema_version"]; ok {
		if _, numeric := v.(float64); !numeric {
			return false, fmt.Errorf("hooks: existing %s has invalid schema_version, refusing to touch", configPath)
		}
	} else {
		doc["schema_version"] = 1
	}
	// Muse Code settings hooks use nested matcher groups; handler fields are a
	// closed set, so only type/command/timeout are emitted. Matcher omitted
	// matches all tools and is valid for UserPromptSubmit.
	upsertHook(doc, "PreToolUse", map[string]any{
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": buildMusePreToolCommand(endpoint, tokenFile),
			"timeout": 10,
		}},
	})
	upsertHook(doc, "UserPromptSubmit", map[string]any{
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": buildMusePromptCommand(endpoint, tokenFile),
			"timeout": 10,
		}},
	})
	return writeDocOpt(configPath, doc, dryRun)
}

func UninstallMuse(configPath string) error {
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		return nil
	}
	doc, err := loadDoc(configPath)
	if err != nil {
		return err
	}
	removeHook(doc, "PreToolUse")
	removeHook(doc, "UserPromptSubmit")
	return writeDoc(configPath, doc)
}

func museStatus(configPath string) (bool, []string, error) {
	return fileAdapterStatus(configPath, func(doc map[string]any) bool {
		return nestedEventInstalled(doc, "PreToolUse") && nestedEventInstalled(doc, "UserPromptSubmit")
	})
}

// ── Hermes (~/.hermes/config.yaml) ─────────────────────────────────

func buildHermesPreToolCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    ti=d.get("tool_input") if isinstance(d.get("tool_input"),dict) else {}
    cmd=ti.get("command","") if isinstance(ti,dict) else ""
    if not isinstance(cmd,str): cmd=""
    target=""
    for key in ("path","file_path","filePath","target_file"):
        v=ti.get(key) if isinstance(ti,dict) else None
        if isinstance(v,str) and v:
            target=v
            break
    tool=d.get("tool_name","")
    if not isinstance(tool,str) or not tool: tool=""
    body=json.dumps({"agentId":"hermes:default","toolName":tool,"toolClass":"","riskSignals":[],"command":cmd,"targetPath":target}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/decide") + `,body,_headers())
    r=json.load(_open(req))
    dec=r.get("decision","hold")
    if dec=="allow":
        sys.exit(0)
    reason="Aperture "+str(r.get("rule",""))
    if dec=="hold":
        reason+=": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
    print(json.dumps({"action":"block","message":reason}))
    sys.exit(0)
except SystemExit:
    raise
except Exception:
    print(json.dumps({"action":"block","message":"Aperture endpoint unreachable - fail closed"}))
    sys.exit(0)`
	return shellSafePython(source)
}

func buildHermesPromptCommand(endpoint, tokenFile string) string {
	source := `import base64,json,sys,urllib.request` + "\n" + pyAuthHeaders(tokenFile) + `try:
    d=json.load(sys.stdin)
    extra=d.get("extra") if isinstance(d.get("extra"),dict) else {}
    prompt=extra.get("user_message","")
    if not isinstance(prompt,str): prompt=""
    if not prompt: sys.exit(0)
    body=json.dumps({"prompt":prompt}).encode()
    req=urllib.request.Request(` + pyEncodedString(endpoint+"/scan-prompt") + `,body,_headers())
    r=json.load(_open(req))
    if r.get("decision")=="hold":
        pats=",".join(r.get("patterns",[]))
        reason="Aperture: credential-shaped content in prompt ("+pats+"). Remove the secret or vault it first: aperture-sensor secrets vault-push"
        print(json.dumps({"action":"block","message":reason}))
except SystemExit:
    raise
except Exception:
    pass`
	return shellSafePython(source)
}

func loadYAMLDoc(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("hooks: existing config malformed, refusing to touch: %w", err)
	}
	if doc == nil {
		doc = map[string]any{}
	}
	return doc, nil
}

func writeYAMLDoc(path string, doc map[string]any) error {
	_, err := writeYAMLDocOpt(path, doc, false)
	return err
}

func writeYAMLDocOpt(path string, doc map[string]any, dryRun bool) (bool, error) {
	out, err := yaml.Marshal(doc)
	if err != nil {
		return false, err
	}
	return writeRawOpt(path, out, dryRun)
}

func hermesHooksRead(doc map[string]any) (map[string]any, bool, error) {
	raw, ok := doc["hooks"]
	if !ok || raw == nil {
		return nil, false, nil
	}
	hooks, ok := raw.(map[string]any)
	if !ok {
		return nil, false, fmt.Errorf("hooks: existing hooks block malformed, refusing to touch")
	}
	return hooks, true, nil
}

func hermesEntries(hooks map[string]any, event string) ([]any, error) {
	raw, ok := hooks[event]
	if !ok || raw == nil {
		return nil, nil
	}
	entries, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("hooks: existing hooks.%s is not a list, refusing to touch", event)
	}
	return entries, nil
}

func upsertHermesHook(hooks map[string]any, event string, entry map[string]any) error {
	entries, err := hermesEntries(hooks, event)
	if err != nil {
		return err
	}
	kept := make([]any, 0, len(entries)+1)
	for _, e := range entries {
		if !containsMarkerValue(e) {
			kept = append(kept, e)
		}
	}
	hooks[event] = append(kept, entry)
	return nil
}

func removeHermesHook(hooks map[string]any, event string) error {
	entries, err := hermesEntries(hooks, event)
	if err != nil {
		return err
	}
	kept := make([]any, 0, len(entries))
	for _, e := range entries {
		if !containsMarkerValue(e) {
			kept = append(kept, e)
		}
	}
	hooks[event] = kept
	return nil
}

func hermesEventInstalled(doc map[string]any, event string) bool {
	hooks, ok, _ := hermesHooksRead(doc)
	if !ok {
		return false
	}
	entries, err := hermesEntries(hooks, event)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if containsMarkerValue(e) {
			return true
		}
	}
	return false
}

func InstallHermes(configPath, endpoint, tokenFile string) error {
	_, err := installHermesOpt(configPath, endpoint, tokenFile, false)
	return err
}

func installHermesOpt(configPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	doc, err := loadYAMLDoc(configPath)
	if err != nil {
		return false, err
	}
	hooks, ok, err := hermesHooksRead(doc)
	if err != nil {
		return false, err
	}
	if !ok {
		hooks = map[string]any{}
		doc["hooks"] = hooks
	}
	// Shell hooks run via shlex.split(shell=False), which parses the quoted
	// single-line base64-wrapped Python command correctly. fail_closed:true
	// blocks on spawn error/timeout/non-JSON as well as explicit block JSON.
	if err := upsertHermesHook(hooks, "pre_tool_call", map[string]any{
		"command":     buildHermesPreToolCommand(endpoint, tokenFile),
		"timeout":     10,
		"fail_closed": true,
	}); err != nil {
		return false, err
	}
	if err := upsertHermesHook(hooks, "pre_llm_call", map[string]any{
		"command": buildHermesPromptCommand(endpoint, tokenFile),
		"timeout": 10,
	}); err != nil {
		return false, err
	}
	return writeYAMLDocOpt(configPath, doc, dryRun)
}

func UninstallHermes(configPath string) error {
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		return nil
	}
	doc, err := loadYAMLDoc(configPath)
	if err != nil {
		return err
	}
	hooks, ok, err := hermesHooksRead(doc)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	if err := removeHermesHook(hooks, "pre_tool_call"); err != nil {
		return err
	}
	if err := removeHermesHook(hooks, "pre_llm_call"); err != nil {
		return err
	}
	return writeYAMLDoc(configPath, doc)
}

func hermesStatus(configPath string) (bool, []string, error) {
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		return false, []string{"config file does not exist"}, nil
	}
	doc, err := loadYAMLDoc(configPath)
	if err != nil {
		return false, nil, err
	}
	return hermesEventInstalled(doc, "pre_tool_call") && hermesEventInstalled(doc, "pre_llm_call"), nil, nil
}
