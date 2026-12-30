package hooksinstall

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func ompAgentDir(home string) string {
	if configured := strings.TrimSpace(os.Getenv("PI_CODING_AGENT_DIR")); configured != "" {
		if strings.HasPrefix(configured, "~/") {
			configured = filepath.Join(home, configured[2:])
		}
		return filepath.Clean(configured)
	}
	profile := strings.TrimSpace(os.Getenv("OMP_PROFILE"))
	if profile == "" {
		profile = strings.TrimSpace(os.Getenv("PI_PROFILE"))
	}
	if profile != "" {
		return filepath.Join(home, ".omp", "profiles", profile, "agent")
	}
	return filepath.Join(home, ".omp", "agent")
}

func buildOmpExtension(endpoint, tokenFile string) string {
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
      agentId: "omp:default",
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
    if (!event || typeof event.text !== "string") return;
    try {
      const reason = await scanPrompt(event.text);
      if (reason) {
        if (ctx && ctx.ui && typeof ctx.ui.notify === "function") {
          try { ctx.ui.notify(reason, "warning"); } catch {}
        }
        return { handled: true };
      }
    } catch {}
    return;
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

func InstallOmp(hooksPreDir, endpoint, tokenFile string) error {
	_, err := installOmpOpt(hooksPreDir, endpoint, tokenFile, false)
	return err
}

func installOmpOpt(hooksPreDir, endpoint, tokenFile string, dryRun bool) (bool, error) {
	extPath := filepath.Join(hooksPreDir, "aperture-decision.js")
	existing, err := os.ReadFile(extPath)
	if err == nil && !containsMarker(string(existing)) {
		return false, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", extPath)
	}
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	return writeRawOpt(extPath, []byte(buildOmpExtension(endpoint, tokenFile)), dryRun)
}

func UninstallOmp(hooksPreDir string) error {
	extPath := filepath.Join(hooksPreDir, "aperture-decision.js")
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
	if err := os.Remove(extPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	_ = os.Remove(hooksPreDir)
	return nil
}

func ompStatus(hooksPreDir string) (bool, []string, error) {
	extPath := filepath.Join(hooksPreDir, "aperture-decision.js")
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
