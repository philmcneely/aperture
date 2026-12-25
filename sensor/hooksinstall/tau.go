package hooksinstall

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const tauExtensionFile = "aperture-policy.py"

func tauExpandHome(home, path string) string {
	path = strings.TrimSpace(path)
	if path == "~" {
		return home
	}
	if home != "" && (strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`)) {
		return filepath.Join(home, path[2:])
	}
	return path
}

func tauHomeDir(home string) string {
	if configured := strings.TrimSpace(os.Getenv("TAU_HOME")); configured != "" {
		return filepath.Clean(tauExpandHome(home, configured))
	}
	return filepath.Join(home, ".tau")
}

func tauExtensionsDir(home string) string {
	return filepath.Join(tauHomeDir(home), "extensions")
}

func tauExtensionPath(extensionsDir string) string {
	return filepath.Join(extensionsDir, tauExtensionFile)
}

func buildTauExtension(endpoint, tokenFile string) string {
	decideB64 := base64.StdEncoding.EncodeToString([]byte(endpoint + "/decide"))
	promptB64 := base64.StdEncoding.EncodeToString([]byte(endpoint + "/scan-prompt"))
	tokenB64 := base64.StdEncoding.EncodeToString([]byte(tokenFile))
	return "# " + marker + `
import base64
import json
import urllib.request

from tau_coding.extensions import (
    ExtensionAPI,
    InputEvent,
    InputHookResult,
    ToolCallHookEvent,
    ToolCallHookResult,
)

ENDPOINT_DECIDE = base64.b64decode(` + pyString(decideB64) + `).decode("utf-8", "surrogateescape")
ENDPOINT_PROMPT = base64.b64decode(` + pyString(promptB64) + `).decode("utf-8", "surrogateescape")
TOKEN_FILE = base64.b64decode(` + pyString(tokenB64) + `).decode("utf-8", "surrogateescape")


def _headers():
    h = {"Content-Type": "application/json"}
    try:
        with open(TOKEN_FILE, encoding="utf-8") as f:
            t = f.read().strip()
        if t:
            h["Authorization"] = "Bearer " + t
    except Exception:
        pass
    return h


def _open(req):
    return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=2)


def _post(url, payload):
    req = urllib.request.Request(url, json.dumps(payload).encode(), _headers())
    return json.load(_open(req))


def _command(args):
    if not isinstance(args, dict):
        args = {}
    cmd = args.get("command", "")
    if isinstance(cmd, list):
        parts = [x if isinstance(x, str) else str(x) for x in cmd]
        if len(parts) >= 3:
            found = False
            for i in range(1, len(parts) - 1):
                p = parts[i].strip()
                if p.startswith("-") and "c" in p.lower():
                    cmd = " ".join(parts[i + 1:])
                    found = True
                    break
            if not found:
                cmd = " ".join(parts)
        else:
            cmd = " ".join(parts)
    elif not isinstance(cmd, str):
        cmd = ""
    if not cmd:
        v = args.get("cmd")
        if isinstance(v, str):
            cmd = v
    return cmd


def _target(args):
    if not isinstance(args, dict):
        args = {}
    for key in ("file_path", "filePath", "absolute_path", "path", "notebook_path", "target_file"):
        v = args.get(key)
        if isinstance(v, str) and v:
            return v
    v = args.get("paths")
    if isinstance(v, list):
        for item in v:
            if isinstance(item, str) and item:
                return item
    return ""


def _gate_tool_call(event: ToolCallHookEvent, context) -> ToolCallHookResult | None:
    try:
        name = getattr(event, "tool_name", "")
        if not isinstance(name, str):
            name = ""
        args = getattr(event, "arguments", {})
        if not isinstance(args, dict):
            args = {}
        cmd = _command(args)
        target = _target(args)
        r = _post(ENDPOINT_DECIDE, {
            "agentId": "tau:default",
            "toolName": name,
            "toolClass": "",
            "riskSignals": [],
            "command": cmd,
            "targetPath": target,
        })
        dec = r.get("decision", "hold") if isinstance(r, dict) else "hold"
        if dec == "allow":
            return None
        reason = "Aperture " + str(r.get("rule", "") if isinstance(r, dict) else "")
        if dec == "hold":
            reason += ": held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry"
        return ToolCallHookResult(block=True, reason=reason)
    except Exception:
        return ToolCallHookResult(block=True, reason="Aperture endpoint unreachable - fail closed")


def _scan_input(event: InputEvent, context) -> InputHookResult | None:
    try:
        if getattr(event, "source", "interactive") != "interactive":
            return None
        text = getattr(event, "text", "")
        if not isinstance(text, str):
            text = ""
        r = _post(ENDPOINT_PROMPT, {"prompt": text})
        if isinstance(r, dict) and r.get("decision") == "hold":
            pats = ",".join(str(x) for x in (r.get("patterns") or []))
            reason = "Aperture: credential-shaped content in prompt (" + pats + "). Remove the secret or vault it first: aperture-sensor secrets vault-push"
            return InputHookResult(action="handled", message=reason)
    except Exception:
        pass
    return None


def setup(tau: ExtensionAPI) -> None:
    tau.on("tool_call", _gate_tool_call)
    tau.on("input", _scan_input)
`
}

func checkTauExtensionsDir(extensionsDir string) error {
	info, err := os.Lstat(extensionsDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("hooks: existing %s is not a directory; refusing to touch", extensionsDir)
	}
	return nil
}

func InstallTau(extensionsDir, endpoint, tokenFile string) error {
	_, err := installTauOpt(extensionsDir, endpoint, tokenFile, false)
	return err
}

func installTauOpt(extensionsDir, endpoint, tokenFile string, dryRun bool) (bool, error) {
	if err := checkTauExtensionsDir(extensionsDir); err != nil {
		return false, err
	}
	extPath := tauExtensionPath(extensionsDir)
	info, err := os.Lstat(extPath)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return false, fmt.Errorf("hooks: existing %s is not a regular file, refusing to overwrite", extPath)
		}
		existing, err := os.ReadFile(extPath)
		if err != nil {
			return false, err
		}
		if !containsMarker(string(existing)) {
			return false, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", extPath)
		}
	} else if !os.IsNotExist(err) {
		return false, err
	}
	return writeRawOpt(extPath, []byte(buildTauExtension(endpoint, tokenFile)), dryRun)
}

func UninstallTau(extensionsDir string) error {
	if err := checkTauExtensionsDir(extensionsDir); err != nil {
		return err
	}
	extPath := tauExtensionPath(extensionsDir)
	info, err := os.Lstat(extPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("hooks: %s is not a regular file, refusing to remove", extPath)
	}
	data, err := os.ReadFile(extPath)
	if err != nil {
		return err
	}
	if !containsMarker(string(data)) {
		return fmt.Errorf("hooks: %s is not Aperture-managed, refusing to remove", extPath)
	}
	if err := os.Remove(extPath); err != nil {
		return err
	}
	_ = os.Remove(extensionsDir)
	return nil
}

func tauStatus(extensionsDir string) (bool, []string, error) {
	if err := checkTauExtensionsDir(extensionsDir); err != nil {
		return false, []string{err.Error()}, nil
	}
	extPath := tauExtensionPath(extensionsDir)
	info, err := os.Lstat(extPath)
	if os.IsNotExist(err) {
		return false, []string{"extension file does not exist"}, nil
	}
	if err != nil {
		return false, nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, []string{"foreign Tau extension file present; refusing to modify"}, nil
	}
	data, err := os.ReadFile(extPath)
	if err != nil {
		return false, nil, err
	}
	if !containsMarker(string(data)) {
		return false, []string{"foreign Tau extension file present; refusing to modify"}, nil
	}
	return true, nil, nil
}
