// Inventory: presence metadata for installed AI tools — binaries, app
// bundles, and data paths. No usage content.
package scan

import (
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
)

// knownBinaries maps tool slugs to executable names probed on PATH.
var knownBinaries = map[string]string{
	"claude-code":      "claude",
	"codex":            "codex",
	"opencode":         "opencode",
	"gemini-cli":       "gemini",
	"copilot-cli":      "copilot",
	"goose":            "goose",
	"aider":            "aider",
	"qwen-code":        "qwen",
	"cursor-cli":       "cursor-agent",
	"zcode":            "zcode",
	"vibe":             "vibe",
	"codebuddy":        "codebuddy",
	"codewhale":        "codewhale",
	"trae":             "traex",
	"jcode":            "jcode",
	"minimax-code":     "mcode",
	"iflow-cli":        "iflow",
	"freehand":         "freehand",
	"tau":              "tau",
	"open-interpreter": "interpreter",
	"mimo-code":        "mimo",
	"letta-code":       "letta",
	"reasonix":         "reasonix",
	"deepseek-harness": "dsh",
	"qoder":            "qoder",
	"omp":              "omp",
}

// knownBundles maps tool slugs to macOS .app bundle paths.
var knownBundles = map[string]string{
	"cursor":         "/Applications/Cursor.app",
	"claude-desktop": "/Applications/Claude.app",
	"chatgpt":        "/Applications/ChatGPT.app",
	"zed":            "/Applications/Zed.app",
	"warp":           "/Applications/Warp.app",
	"vscode":         "/Applications/Visual Studio Code.app",
}

// Inventory detects installed AI tools via binaries, app bundles, and
// resolved data paths (presence only — never reads usage content).
func Inventory() []contract.InventoryItem {
	var out []contract.InventoryItem
	seen := map[string]bool{}
	add := func(item contract.InventoryItem) {
		key := item.ToolSlug + "|" + item.DetectedVia + "|" + item.Detail
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, item)
	}

	for slug, bin := range knownBinaries {
		if p, err := exec.LookPath(bin); err == nil {
			add(contract.InventoryItem{ToolSlug: slug, DetectedVia: "binary", Detail: p})
		}
	}
	if runtime.GOOS == "darwin" {
		for slug, bundle := range knownBundles {
			if st, err := os.Stat(bundle); err == nil && st.IsDir() {
				add(contract.InventoryItem{ToolSlug: slug, DetectedVia: "app_bundle", Detail: bundle})
			}
		}
	}
	// Data-path presence: a resolved store implies the tool is/was installed.
	for _, d := range paths.Discover() {
		slug := d.Bundle.Slug
		if i := strings.IndexByte(slug, '.'); i > 0 {
			slug = slug[:i]
		}
		if slug == "credentials" {
			continue
		}
		add(contract.InventoryItem{ToolSlug: slug, DetectedVia: "data_path", Detail: d.Resolved})
	}
	if len(out) > 500 {
		out = out[:500]
	}
	return out
}
