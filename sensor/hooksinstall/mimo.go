package hooksinstall

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const mimoPluginFile = "aperture-policy.ts"

func mimoConfigDir(home string) string {
	if configured := strings.TrimSpace(os.Getenv("MIMOCODE_HOME")); configured != "" && filepath.IsAbs(configured) {
		return filepath.Join(filepath.Clean(configured), "config")
	}
	if configured := strings.TrimSpace(os.Getenv("MIMOCODE_CONFIG_DIR")); configured != "" && filepath.IsAbs(configured) {
		return filepath.Clean(configured)
	}
	if configured := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); configured != "" {
		return filepath.Join(filepath.Clean(configured), "mimocode")
	}
	return filepath.Join(home, ".config", "mimocode")
}

func mimoPluginDir(home string) string {
	return filepath.Join(mimoConfigDir(home), "plugin")
}

func buildMimoPlugin(endpoint, tokenFile string) string {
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
  const value = args && typeof args === "object" ? (args.command ?? args.cmd ?? args.script ?? "") : "";
  if (typeof value === "string") return value;
  if (Array.isArray(value)) {
    const parts = value.map((part) => (typeof part === "string" ? part : String(part)));
    if (parts.length >= 3) {
      for (let i = 1; i < parts.length - 1; i++) {
        const p = parts[i].trim();
        if (p.startsWith("-") && p.toLowerCase().includes("c")) {
          return parts.slice(i + 1).join(" ");
        }
      }
    }
    return parts.join(" ");
  }
  return "";
}

function targetFrom(tool, args) {
  if (!args || typeof args !== "object") return "";
  for (const key of ["file_path", "filePath", "absolute_path", "path", "notebook_path", "target_file"]) {
    if (typeof args[key] === "string" && args[key]) return args[key];
  }
  if (Array.isArray(args.paths)) {
    for (const item of args.paths) {
      if (typeof item === "string" && item) return item;
    }
  }
  if (typeof args.patch_text === "string") {
    const match = args.patch_text.match(/^\*\*\* (?:Add|Update|Delete|Move to) File: (.+)$/m);
    if (match) return match[1].trim();
  }
  return "";
}

async function checkTool(input, output) {
  const args = output && output.args && typeof output.args === "object" ? output.args : {};
  const toolName = String(input && input.tool ? input.tool : "");
  const body = await post("/decide", {
    agentId: "mimo-code:default",
    toolName,
    toolClass: "",
    riskSignals: [],
    command: commandFrom(args),
    targetPath: targetFrom(toolName, args),
  });
  const dec = body && typeof body.decision === "string" ? body.decision : "hold";
  if (dec === "allow") return "";
  let reason = "Aperture " + (body && body.rule ? body.rule : "");
  if (dec === "hold") reason += ": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry";
  return reason;
}

async function scanPrompt(prompt) {
  const body = await post("/scan-prompt", { prompt });
  if (body && body.decision === "hold") {
    const pats = Array.isArray(body.patterns) ? body.patterns.join(",") : "";
    return "Aperture: credential-shaped content in prompt (" + pats + "). Remove the secret or vault it first: aperture-sensor secrets vault-push";
  }
  return "";
}

function cancel(output, reason) {
  if (output && typeof output === "object") {
    output.cancel = true;
    output.cancelReason = reason;
  }
}

const server = async () => ({
  "tool.execute.before": async (input, output) => {
    let reason = "";
    try {
      reason = await checkTool(input, output);
    } catch {
      reason = "Aperture endpoint unreachable - fail closed";
    }
    if (reason) {
      cancel(output, reason);
      throw new Error(reason);
    }
  },
  "session.userQuery.pre": async (input, output) => {
    try {
      const prompt = input && typeof input.query === "string" ? input.query : "";
      if (!prompt) return;
      const reason = await scanPrompt(prompt);
      if (reason) cancel(output, reason);
    } catch {}
  },
});

export default { id: "aperture-policy", server };
`
}

func checkMimoPluginDir(pluginsDir string) error {
	info, err := os.Lstat(pluginsDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("hooks: existing %s is not a directory; refusing to touch", pluginsDir)
	}
	return nil
}

func InstallMimo(pluginsDir, endpoint, tokenFile string) error {
	_, err := installMimoOpt(pluginsDir, endpoint, tokenFile, false)
	return err
}

func installMimoOpt(pluginsDir, endpoint, tokenFile string, dryRun bool) (bool, error) {
	if err := checkMimoPluginDir(pluginsDir); err != nil {
		return false, err
	}
	pluginPath := filepath.Join(pluginsDir, mimoPluginFile)
	info, err := os.Lstat(pluginPath)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return false, fmt.Errorf("hooks: existing %s is not a regular file, refusing to overwrite", pluginPath)
		}
		existing, err := os.ReadFile(pluginPath)
		if err != nil {
			return false, err
		}
		if !containsMarker(string(existing)) {
			return false, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", pluginPath)
		}
	} else if !os.IsNotExist(err) {
		return false, err
	}
	return writeRawOpt(pluginPath, []byte(buildMimoPlugin(endpoint, tokenFile)), dryRun)
}

func UninstallMimo(pluginsDir string) error {
	if err := checkMimoPluginDir(pluginsDir); err != nil {
		return err
	}
	pluginPath := filepath.Join(pluginsDir, mimoPluginFile)
	info, err := os.Lstat(pluginPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("hooks: %s is not a regular file, refusing to remove", pluginPath)
	}
	data, err := os.ReadFile(pluginPath)
	if err != nil {
		return err
	}
	if !containsMarker(string(data)) {
		return fmt.Errorf("hooks: %s is not Aperture-managed, refusing to remove", pluginPath)
	}
	if err := os.Remove(pluginPath); err != nil {
		return err
	}
	_ = os.Remove(pluginsDir)
	return nil
}

func mimoStatus(pluginsDir string) (bool, []string, error) {
	if err := checkMimoPluginDir(pluginsDir); err != nil {
		return false, []string{err.Error()}, nil
	}
	pluginPath := filepath.Join(pluginsDir, mimoPluginFile)
	info, err := os.Lstat(pluginPath)
	if os.IsNotExist(err) {
		return false, []string{"plugin file does not exist"}, nil
	}
	if err != nil {
		return false, nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, []string{"foreign MiMo Code plugin file present; refusing to modify"}, nil
	}
	data, err := os.ReadFile(pluginPath)
	if err != nil {
		return false, nil, err
	}
	if !containsMarker(string(data)) {
		return false, []string{"foreign MiMo Code plugin file present; refusing to modify"}, nil
	}
	return true, nil, nil
}
