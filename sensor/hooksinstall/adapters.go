package hooksinstall

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/aperture-security/aperture/sensor/localauth"
)

type Scope string

const (
	ScopeUser    Scope = "user"
	ScopeManaged Scope = "managed"
)

type InstallOptions struct {
	Endpoint     string
	TokenFile    string
	Scope        Scope
	SettingsPath string
	DryRun       bool
}

type Change struct {
	Adapter string   `json:"adapter"`
	Path    string   `json:"path"`
	Changed bool     `json:"changed"`
	DryRun  bool     `json:"dryRun"`
	Notes   []string `json:"notes,omitempty"`
}

type Status struct {
	Adapter    string   `json:"adapter"`
	Path       string   `json:"path"`
	Installed  bool     `json:"installed"`
	Degraded   bool     `json:"degraded,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
	Advisories []string `json:"advisories,omitempty"`
}

type AdapterInfo struct {
	ID                    string   `json:"id"`
	Name                  string   `json:"name"`
	Agents                []string `json:"agents"`
	Events                []string `json:"events"`
	Scopes                []string `json:"scopes"`
	Requires              string   `json:"requires,omitempty"`
	Notes                 []string `json:"notes,omitempty"`
	HostHookFailureMode   string   `json:"hostHookFailureMode"`
	PromptHookFailureMode string   `json:"promptHookFailureMode"`
	WindowsHookExecution  string   `json:"windowsHookExecution"`
}

type Adapter interface {
	Info() AdapterInfo
	Install(home string, opts InstallOptions) (Change, error)
	Uninstall(home string, opts InstallOptions) (Change, error)
	Status(home string, opts InstallOptions) (Status, error)
}

type adapterDef struct {
	info         AdapterInfo
	userPath     func(home string) string
	managedPaths map[string]string
	needsPython  bool
	install      func(path string, opts InstallOptions) (bool, error)
	uninstall    func(path string) error
	status       func(path string) (bool, []string, error)
}

func (a *adapterDef) Info() AdapterInfo {
	info := a.info
	info.Agents = append([]string(nil), info.Agents...)
	info.Events = append([]string(nil), info.Events...)
	info.Scopes = append([]string(nil), info.Scopes...)
	info.Notes = append([]string(nil), info.Notes...)
	return info
}

func (a *adapterDef) resolvePath(home string, opts InstallOptions) (string, error) {
	if opts.SettingsPath != "" {
		return opts.SettingsPath, nil
	}
	scope := opts.Scope
	if scope == "" {
		scope = ScopeUser
	}
	switch scope {
	case ScopeUser:
		return a.userPath(home), nil
	case ScopeManaged:
		p := a.managedPaths[runtime.GOOS]
		if p == "" {
			return "", fmt.Errorf("adapter %s does not support managed scope on %s", a.info.ID, runtime.GOOS)
		}
		return p, nil
	default:
		return "", fmt.Errorf("unknown hook scope %q (user|managed)", scope)
	}
}

func (a *adapterDef) Install(home string, opts InstallOptions) (Change, error) {
	if opts.TokenFile == "" {
		return Change{}, fmt.Errorf("local auth token file path is required")
	}
	if err := ensureAbsoluteEndpoint(opts.Endpoint); err != nil {
		return Change{}, err
	}
	path, err := a.resolvePath(home, opts)
	if err != nil {
		return Change{}, err
	}
	changed, err := a.install(path, opts)
	if err != nil {
		return Change{}, err
	}
	return Change{
		Adapter: a.info.ID, Path: path, Changed: changed, DryRun: opts.DryRun,
		Notes: append([]string(nil), a.info.Notes...),
	}, nil
}

func (a *adapterDef) Uninstall(home string, opts InstallOptions) (Change, error) {
	path, err := a.resolvePath(home, opts)
	if err != nil {
		return Change{}, err
	}
	status, err := a.Status(home, opts)
	if err != nil {
		return Change{}, err
	}
	if opts.DryRun || !status.Installed {
		return Change{Adapter: a.info.ID, Path: path, Changed: status.Installed, DryRun: opts.DryRun}, nil
	}
	if err := a.uninstall(path); err != nil {
		return Change{}, err
	}
	return Change{Adapter: a.info.ID, Path: path, Changed: true, DryRun: false}, nil
}

func (a *adapterDef) Status(home string, opts InstallOptions) (Status, error) {
	path, err := a.resolvePath(home, opts)
	if err != nil {
		return Status{}, err
	}
	installed, warnings, err := a.status(path)
	if err != nil {
		return Status{}, err
	}
	status := Status{Adapter: a.info.ID, Path: path, Installed: installed, Warnings: warnings}
	if installed {
		tokenFile := opts.TokenFile
		if tokenFile == "" {
			tokenFile = localauth.ResolvePath(home)
		}
		if _, err := localauth.Read(tokenFile); err != nil {
			status.Warnings = append(status.Warnings, "local auth token file unusable: "+err.Error())
		}
		if a.needsPython {
			if _, err := exec.LookPath("python3"); err != nil {
				status.Warnings = append(status.Warnings, "hook runtime python3 not found on PATH")
			}
		}
		status.Degraded = len(status.Warnings) > 0
		status.Advisories = append(status.Advisories, failureModeAdvisories(a.info, runtime.GOOS)...)
	}
	return status, nil
}

func managedPathFor(goos, id string) string {
	paths := map[string]map[string]string{
		"claude": {
			"darwin":  "/Library/Application Support/ClaudeCode/managed-settings.d/aperture.json",
			"linux":   "/etc/claude-code/managed-settings.d/aperture.json",
			"windows": `C:\Program Files\ClaudeCode\managed-settings.d\aperture.json`,
		},
		"gemini": {
			"darwin":  "/Library/Application Support/GeminiCli/settings.json",
			"linux":   "/etc/gemini-cli/settings.json",
			"windows": `C:\ProgramData\gemini-cli\settings.json`,
		},
		"codex": {
			"darwin":  "/etc/codex/hooks.json",
			"linux":   "/etc/codex/hooks.json",
			"windows": `C:\ProgramData\OpenAI\Codex\hooks.json`,
		},
		"cursor": {
			"darwin":  "/Library/Application Support/Cursor/hooks.json",
			"linux":   "/etc/cursor/hooks.json",
			"windows": `C:\ProgramData\Cursor\hooks.json`,
		},
		"copilot": {
			"darwin":  "/Library/Application Support/github-copilot/policy.d/aperture.json",
			"linux":   "/etc/github-copilot/policy.d/aperture.json",
			"windows": `C:\ProgramData\GitHub\Copilot\policy.d\aperture.json`,
		},
		"windsurf": {
			"darwin":  "/Library/Application Support/Windsurf/hooks.json",
			"linux":   "/etc/windsurf/hooks.json",
			"windows": `C:\ProgramData\Windsurf\hooks.json`,
		},
		"qwen": {
			"darwin":  "/Library/Application Support/QwenCode/settings.json",
			"linux":   "/etc/qwen-code/settings.json",
			"windows": `C:\ProgramData\qwen-code\settings.json`,
		},
	}
	return paths[id][goos]
}

func managedMap(id string) map[string]string {
	return map[string]string{
		"darwin":  managedPathFor("darwin", id),
		"linux":   managedPathFor("linux", id),
		"windows": managedPathFor("windows", id),
	}
}

func scopesFor(id string) []string {
	if managedPathFor("linux", id) != "" {
		return []string{string(ScopeUser), string(ScopeManaged)}
	}
	return []string{string(ScopeUser)}
}

var allAdapters = []Adapter{
	&adapterDef{
		info: AdapterInfo{
			ID: "claude", Name: "Claude Code / Claude Desktop / Cowork", Agents: []string{"claude-code", "claude-desktop", "claude-cowork"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("claude"),
			Notes: []string{"PreToolUse uses onFailure:block so host hook failures/timeouts deny rather than allow. UserPromptSubmit secret prevention fails open if the local endpoint is unavailable by design. User-scope ~/.claude/settings.json hooks apply to Claude Code and the Claude Desktop Code tab; managed-settings.d hooks are read by Claude Code, Claude Desktop tasks/chats/local Code sessions, and local Cowork sessions. The Desktop title-generation first prompt and full-VM-sandbox or remote Cowork sessions bypass device hooks; GUI bash tool names use mcp__workspace__bash."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".claude", "settings.json") },
		managedPaths: managedMap("claude"),
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			if opts.Scope == ScopeManaged {
				return installClaudeManagedOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
			}
			return installClaudeOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallClaude(path) },
		status: func(path string) (bool, []string, error) {
			return fileAdapterStatus(path, func(doc map[string]any) bool {
				return nestedEventInstalled(doc, "PreToolUse") && nestedEventInstalled(doc, "UserPromptSubmit")
			})
		},
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "codex", Name: "Codex", Agents: []string{"codex"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("codex"),
			Notes: []string{"User hooks require interactive trust review (/hooks); managed system hooks are trusted by policy. PreToolUse uses onFailure:block; UserPromptSubmit secret prevention fails open on endpoint outage by design."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".codex", "hooks.json") },
		managedPaths: managedMap("codex"),
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installCodexOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallCodex(path) },
		status: func(path string) (bool, []string, error) {
			return fileAdapterStatus(path, func(doc map[string]any) bool {
				return nestedEventInstalled(doc, "PreToolUse") && nestedEventInstalled(doc, "UserPromptSubmit")
			})
		},
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "droid", Name: "Factory Droid", Agents: []string{"factory-droid"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("droid"),
			Notes: []string{"Writes ~/.factory/hooks.json; PreToolUse uses onFailure:block and UserPromptSubmit secret prevention fails open on outage by design. Hook commands use base64-wrapped inline Python safe for POSIX sh and Windows cmd.exe."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".factory", "hooks.json") },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installDroidOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallDroid(path) },
		status:    func(path string) (bool, []string, error) { return droidStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "gemini", Name: "Gemini CLI", Agents: []string{"gemini-cli"},
			Events: []string{"BeforeTool", "BeforeAgent"}, Scopes: scopesFor("gemini"),
			Notes: []string{"Gemini hook crash/timeout is upstream fail-open; generated script exits 2 on reachable errors. BeforeAgent secret prevention fails open on endpoint outage by design."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".gemini", "settings.json") },
		managedPaths: managedMap("gemini"),
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installGeminiOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallGemini(path) },
		status: func(path string) (bool, []string, error) {
			return fileAdapterStatus(path, func(doc map[string]any) bool {
				return nestedEventInstalled(doc, "BeforeTool") && nestedEventInstalled(doc, "BeforeAgent")
			})
		},
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "opencode", Name: "OpenCode", Agents: []string{"opencode"},
			Events: []string{"tool.execute.before"}, Scopes: scopesFor("opencode"),
			Notes: []string{"Plugin fails closed if the local endpoint is unreachable."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".config", "opencode") },
		managedPaths: map[string]string{},
		install: func(path string, opts InstallOptions) (bool, error) {
			return installOpenCodeOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallOpenCode(path) },
		status: func(path string) (bool, []string, error) {
			plugin := filepath.Join(path, "plugin", "aperture-decision.js")
			data, err := os.ReadFile(plugin)
			if os.IsNotExist(err) {
				return false, []string{"plugin file does not exist"}, nil
			}
			if err != nil {
				return false, nil, err
			}
			installed := containsMarkerValue(string(data))
			return installed, nil, nil
		},
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "cursor", Name: "Cursor / Cursor CLI", Agents: []string{"cursor", "cursor-cli"},
			Events: []string{"preToolUse", "beforeReadFile", "beforeSubmitPrompt"}, Scopes: scopesFor("cursor"),
			Notes: []string{"Shared by the Cursor IDE and Cursor CLI (cursor-agent) through ~/.cursor/hooks.json. Uses Cursor native permission deny response; endpoint failures emit deny and exit 2. Cursor CLI headless (-p) runs currently skip beforeSubmitPrompt, so prompt-secret prevention is not guaranteed in headless mode; beforeSubmitPrompt secret prevention fails open on endpoint outage by design."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".cursor", "hooks.json") },
		managedPaths: managedMap("cursor"),
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installCursorOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallCursor(path) },
		status: func(path string) (bool, []string, error) {
			return fileAdapterStatus(path, func(doc map[string]any) bool {
				return flatEventInstalled(doc, "preToolUse") && flatEventInstalled(doc, "beforeReadFile") && flatEventInstalled(doc, "beforeSubmitPrompt")
			})
		},
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "copilot", Name: "Copilot CLI / VS Code Copilot",
			Agents: []string{"copilot-cli", "vscode"},
			Events: []string{"preToolUse"}, Scopes: scopesFor("copilot"),
			Notes: []string{"Shared Copilot hook file; non-zero hook exit requests deny."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".copilot", "hooks", "aperture.json") },
		managedPaths: managedMap("copilot"),
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installCopilotOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallCopilot(path) },
		status: func(path string) (bool, []string, error) {
			return fileAdapterStatus(path, func(doc map[string]any) bool { return flatEventInstalled(doc, "preToolUse") })
		},
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "windsurf", Name: "Windsurf / Cascade",
			Agents: []string{"windsurf"},
			Events: append([]string(nil), windsurfEvents...), Scopes: scopesFor("windsurf"),
			Notes: []string{"Pre-action events deny via exit code 2; endpoint failures also exit 2. pre_user_prompt secret prevention fails open on endpoint outage by design."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".codeium", "windsurf", "hooks.json") },
		managedPaths: managedMap("windsurf"),
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installWindsurfOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallWindsurf(path) },
		status: func(path string) (bool, []string, error) {
			return fileAdapterStatus(path, func(doc map[string]any) bool {
				for _, event := range windsurfEvents {
					if !flatEventInstalled(doc, event) {
						return false
					}
				}
				return true
			})
		},
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "qwen", Name: "Qwen Code", Agents: []string{"qwen-code"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("qwen"),
			Notes: []string{"Strict JSON only; comments/trailing commas are refused rather than rewritten. UserPromptSubmit secret prevention fails open on endpoint outage by design."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".qwen", "settings.json") },
		managedPaths: managedMap("qwen"),
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installQwenOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallQwen(path) },
		status: func(path string) (bool, []string, error) {
			return fileAdapterStatus(path, func(doc map[string]any) bool {
				return nestedEventInstalled(doc, "PreToolUse") && nestedEventInstalled(doc, "UserPromptSubmit")
			})
		},
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "cline", Name: "Cline CLI", Agents: []string{"cline-standalone"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("cline"),
			Notes: []string{"Global file hooks at ~/.cline/hooks/PreToolUse.sh and UserPromptSubmit.sh; return cancel/errorMessage JSON. PreToolUse fails closed on endpoint errors; UserPromptSubmit secret prevention fails open on outage by design."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".cline", "hooks") },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installClineOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallCline(path) },
		status:    func(path string) (bool, []string, error) { return clineStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "kiro", Name: "Kiro", Agents: []string{"kiro"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("kiro"),
			Notes: []string{"Writes ~/.kiro/hooks/aperture-policy.json; hook commands use base64-wrapped inline Python safe for POSIX sh and Windows cmd.exe. PreToolUse fails closed on errors; UserPromptSubmit secret prevention fails open on outage by design."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".kiro", "hooks", "aperture-policy.json") },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installKiroOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallKiro(path) },
		status:    func(path string) (bool, []string, error) { return kiroStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "omp", Name: "Oh My Pi (omp)", Agents: []string{"omp"},
			Events: []string{"tool_call", "input"}, Scopes: scopesFor("omp"),
			Notes: []string{"Extension module under <agentDir>/hooks/pre/aperture-decision.js (default ~/.omp/agent, OMP_PROFILE/PI_PROFILE and PI_CODING_AGENT_DIR aware). tool_call failures fail closed with block/reason; input prompt-secret matches return handled:true with a warning and fail open on endpoint outage by design. input runs at interactive/RPC submission ingress; print and ACP input are outside omp's input interception contract (tool_call still gates tools)."},
		},
		userPath:     func(home string) string { return filepath.Join(ompAgentDir(home), "hooks", "pre") },
		managedPaths: map[string]string{},
		install: func(path string, opts InstallOptions) (bool, error) {
			return installOmpOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallOmp(path) },
		status:    func(path string) (bool, []string, error) { return ompStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "codewhale", Name: "CodeWhale", Agents: []string{"codewhale"},
			Events: []string{"tool_call_before", "message_submit"}, Scopes: scopesFor("codewhale"),
			Notes: []string{"Managed marker block in $CODEWHALE_HOME/config.toml (default ~/.codewhale/config.toml, legacy ~/.deepseek/config.toml fallback; CODEWHALE_CONFIG_PATH/DEEPSEEK_CONFIG_PATH respected); preserves foreign TOML, enables [hooks].enabled, and refuses malformed/ambiguous hooks config. tool_call_before sets background:false and continue_on_error:false (host timeouts/spawn failures fail closed) and prints decision:deny JSON on deny/hold/unreachable errors while staying silent on allow. message_submit reads stdin text, prints structured reason JSON and exits 2 on credential shapes without echoing, and fails open on endpoint outage by design. Operator hooks fire only in the interactive TUI, Runtime API threads (tool_call_before only), ACP foreground tool gate, and codewhale exec --hooks (tool_call_before only); operator tool_call_before never sees sub-agent tool calls, and message_submit does not fire outside the TUI. Project .codewhale/hooks.toml requires workspace trust plus /hooks approve."},
		},
		userPath:    func(home string) string { return codewhaleConfigFile(home) },
		needsPython: true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installCodeWhaleOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallCodeWhale(path) },
		status:    func(path string) (bool, []string, error) { return codewhaleStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "jcode", Name: "jcode", Agents: []string{"jcode"},
			Events: []string{"pre_tool"}, Scopes: scopesFor("jcode"),
			Notes: []string{"Writes Python hook script <jcode home>/hooks/aperture_pre_tool.py and a marker-managed [hooks] pre_tool entry in $JCODE_HOME/config.toml (default ~/.jcode); preserves foreign TOML and refuses malformed/ambiguous config or an existing foreign pre_tool key. jcode executes the hook command directly (no shell) with JCODE_HOOK_TOOL_NAME and tool input JSON on stdin. The script prints nested permissionDecision:deny JSON on deny/hold/unreachable errors and stays silent on allow; script-level errors fail closed, while jcode host timeout/spawn/crash fails open (documented host limit; jcode has no fail-closed hook switch). JCODE_HOOK_PRE_TOOL env override wins over config (empty disables). No prompt-secret gate is claimed because jcode exposes no synchronous prompt-submission hook."},
		},
		userPath:     func(home string) string { return jcodeConfigFile(home) },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installJcodeOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallJcode(path) },
		status:    func(path string) (bool, []string, error) { return jcodeStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "minimax", Name: "MiniMax Code", Agents: []string{"minimax-code"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("minimax"),
			Notes: []string{"Writes Python hook scripts <data dir>/hooks/aperture-decision-hook-pre-tool.py and aperture-decision-hook-prompt.py plus marker-identified PreToolUse and UserPromptSubmit entries in <data dir>/hooks.json (MINIMAX_DATA_DIR/MAVIS_DATA_DIR/MINIMAX_PROFILE aware; default ~/.minimax); preserves foreign hooks/config and refuses malformed JSON or non-regular files. Enables the top-level hook scope only when no foreign hooks are present; a disabled scope containing foreign hooks is refused unchanged. PreToolUse prints nested hookSpecificOutput.permissionDecision:deny JSON on deny/hold/unreachable errors and stays silent on allow (script-level errors fail closed). UserPromptSubmit blocks credential-shaped prompts with decision:block without echoing and fails open on endpoint outage by design. MiniMax host hook timeouts/spawn failures/crashes fail open by design (no fail-closed host switch). Project .minimax/hooks.json hooks use a separate project enablement scope and are not modified; no managed scope is invented."},
		},
		userPath:    func(home string) string { return minimaxConfigFile(home) },
		needsPython: true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installMinimaxOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallMinimax(path) },
		status:    func(path string) (bool, []string, error) { return minimaxStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "iflow", Name: "iFlow CLI", Agents: []string{"iflow-cli"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("iflow"),
			Notes: []string{"Writes Python hook scripts <config dir>/hooks/aperture-decision-hook-pre-tool.py and aperture-decision-hook-prompt.py plus marker-identified PreToolUse and UserPromptSubmit matcher groups in ~/.iflow/settings.json (strict JSON only; comments/trailing commas are refused rather than rewritten). Preserves foreign settings/hooks and refuses malformed JSON, non-regular files, or foreign scripts. iFlow discards stdout JSON that lacks a top-level decision/reason, so PreToolUse prints both top-level decision:block and nested hookSpecificOutput.permissionDecision:deny on deny/hold/unreachable errors while staying silent on allow (script-level errors fail closed). UserPromptSubmit blocks credential-shaped prompts with exit 2 + stderr reason without echo (interactive and headless paths both honor blocked/exit 2) and fails open on endpoint outage by design. iFlow host hook timeouts/spawn failures/crashes fail open (no fail-closed host switch). Project .iflow/settings.json hooks require workspace trust and are not modified. IFLOW_HOME relocates session history but the current host hook loader reads ~/.iflow/settings.json. Windows paths unverified."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".iflow", "settings.json") },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installIflowOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallIflow(path) },
		status:    func(path string) (bool, []string, error) { return iflowStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "freehand", Name: "Freehand", Agents: []string{"freehand"},
			Events: []string{"pre_bash"}, Scopes: scopesFor("freehand"),
			Notes: []string{"Writes Python hook script <config dir>/hooks/aperture-decision-hook-pre-bash.py and a marker-identified pre_bash entry in $FREEHAND_HOME/config.json (default ~/.freehand/config.json; FREEHAND_HOME respected; strict JSON only). Preserves foreign settings/hooks and restores string/object/array pre_bash entries as arrays while replacing only marker-managed entries; refuses malformed JSON, non-regular files, or foreign scripts. pre_bash receives {event,session,cwd,command} on stdin (bash is the only tool; MCP calls run through bash), posts to /decide, writes deny/hold/unreachable reasons to stderr without echoing the command, and exits 2 on deny/hold/unreachable; allow exits 0 silently. Freehand treats any non-zero hook exit, hook timeout, missing binary, hook crash, or runner error as a block (pre_bash fails closed at host and script levels). Freehand has no synchronous prompt-submit hook and supports only user config.json (no project or managed config layer), so no prompt-secret gate is claimed and no managed scope is invented. Windows support runs through WSL/Git Bash and remains unverified."},
		},
		userPath:     func(home string) string { return freehandConfigFile(home) },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installFreehandOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallFreehand(path) },
		status:    func(path string) (bool, []string, error) { return freehandStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "tau", Name: "Tau", Agents: []string{"tau"},
			Events: []string{"tool_call", "input"}, Scopes: scopesFor("tau"),
			Notes: []string{"Writes user extension <TAU_HOME>/extensions/aperture-policy.py (default ~/.tau/extensions; TAU_HOME supports leading tilde) and preserves foreign extension files; refuses symlinked/non-regular paths or a foreign aperture-policy.py. Registers Tau extension hooks tool_call and input: tool_call receives tool_name/arguments, posts to /decide, returns ToolCallHookResult(block=True, reason=...) on deny/hold/unreachable errors and stays silent on allow; Tau blocks tool_call handler exceptions fail-closed and the script catches all errors to block. input receives prompt text/source, posts source=interactive prompts to /scan-prompt, consumes credential-shaped prompts with InputHookResult(action=handled, message=...) without echoing, and fails open on endpoint outage/errors by design; source=extension inputs are skipped, while Tau labels direct interactive/print/RPC prompts and subagent task prompts as interactive so delegated tasks can also be consumed if credential-shaped. Disabling the extension via /extensions or TAU_DISABLED_EXTENSIONS prevents loading. No managed scope is invented; project extensions require trust and are not modified. Windows paths unverified."},
		},
		userPath:     func(home string) string { return tauExtensionsDir(home) },
		managedPaths: map[string]string{},
		install: func(path string, opts InstallOptions) (bool, error) {
			return installTauOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallTau(path) },
		status:    func(path string) (bool, []string, error) { return tauStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "open-interpreter", Name: "Open Interpreter", Agents: []string{"open-interpreter"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("open-interpreter"),
			Notes: []string{"Writes Codex-format hooks.json to $INTERPRETER_HOME/hooks.json (default ~/.openinterpreter/hooks.json; INTERPRETER_HOME used verbatim, CODEX_HOME ignored); preserves foreign hooks/config and refuses malformed JSON, non-object hooks, non-array events, or symlinked/non-regular files. User hooks require interactive trust review (/hooks); managed /etc/codex hooks are shared with Codex and not claimed/modified. PreToolUse uses matcher \"*\", timeout 10s, onFailure:block (honored on current main; release 0.0.71 has no host fail-closed switch), extracts command strings/arrays (shell -lc reduced) and path targets, prints nested permissionDecision:deny JSON on deny/hold/unreachable while printing {} on allow, and exits 2 with non-empty stderr on script/endpoint errors so script-level failures fail closed (host timeout/crash behavior is release-dependent). UserPromptSubmit blocks credential-shaped prompts with decision:block without echo and fails open on endpoint outage by design. Project .openinterpreter hooks require project trust and are not modified. Windows paths unverified."},
		},
		userPath:     func(home string) string { return openInterpreterHooksPath(home) },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installOpenInterpreterOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallOpenInterpreter(path) },
		status:    func(path string) (bool, []string, error) { return openInterpreterStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "mimo", Name: "MiMo Code", Agents: []string{"mimo-code"},
			Events: []string{"tool.execute.before", "session.userQuery.pre"}, Scopes: scopesFor("mimo"),
			Notes: []string{"Writes TypeScript plugin <config dir>/plugin/aperture-policy.ts (default ~/.config/mimocode/plugin; absolute MIMOCODE_HOME -> <home>/config, XDG_CONFIG_HOME and explicit absolute MIMOCODE_CONFIG_DIR honored); preserves foreign plugin files and refuses symlinked/non-regular paths or a foreign aperture-policy.ts. Registers tool.execute.before and session.userQuery.pre: tool.execute.before posts tool id/args (shell -lc arrays reduced, path/apply_patch targets) to /decide, sets output.cancel and throws on deny/hold/unreachable errors (script catches all errors to fail closed; external plugin handler rejection fails the tool call). session.userQuery.pre posts visible user query text to /scan-prompt, cancels before the model step with output.cancel/cancelReason without echoing on credential shapes, and fails open on endpoint outage/errors by design. Host --pure/MIMOCODE_PURE skips external plugins; Node builds and MIMOCODE_ONLY_CONFIG_DIR_PLUGINS only load plugins under MIMOCODE_CONFIG_DIR; file hook directories are not used (they fail open and circuit-break); project .mimocode plugins are not modified; no managed scope is invented. Windows paths unverified."},
		},
		userPath:     func(home string) string { return mimoPluginDir(home) },
		managedPaths: map[string]string{},
		install: func(path string, opts InstallOptions) (bool, error) {
			return installMimoOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallMimo(path) },
		status:    func(path string) (bool, []string, error) { return mimoStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "letta", Name: "Letta Code", Agents: []string{"letta-code"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("letta"),
			Notes: []string{"Writes marker-identified command hooks to <config dir>/settings.json (default ~/.letta/settings.json; absolute LETTA_CONFIG_DIR honored; relative LETTA_CONFIG_DIR is rejected by the host). Preserves foreign settings and hooks, creates a one-time <settings>.aperture.bak, and refuses malformed JSON, non-object hooks, non-array PreToolUse/UserPromptSubmit values, or symlinked/non-regular files. Upstream marks harness hooks deprecated (replacement Mods are not used: mods fail open on handler errors and do not provide this synchronous prompt gate). PreToolUse uses matcher \"*\" with timeout 10000 ms + quiet and posts tool name/args (command strings or arrays with shell -lc reduced, cmd forms, path targets, apply_patch file paths) to /decide; on allow it exits silently 0, on deny/hold it writes the reason to stderr and exits 2, and script/endpoint errors also exit 2 with stderr (fail closed). Letta treats only exit 2 as blocking; host timeout/crash/non-2 hook errors fail open and a project .letta/settings.json or settings.local.json hooks.disabled:true disables hooks (project settings require workspace trust and are not modified). UserPromptSubmit posts prompt text to /scan-prompt, writes credential-shape patterns plus vault-push guidance to stderr without echoing the prompt and exits 2, and fails open on endpoint outage/errors by design. No managed scope is invented; Windows paths unverified."},
		},
		userPath:     func(home string) string { return lettaSettingsPath(home) },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installLettaOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallLetta(path) },
		status:    func(path string) (bool, []string, error) { return lettaStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "dsh", Name: "DeepSeek Harness", Agents: []string{"deepseek-harness"},
			Events: []string{"tools/pre-execute", "agent/pre-step"}, Scopes: scopesFor("dsh"),
			Notes: []string{"Writes a marker-managed insert row to <DSH_HOME>/cordis.patch.yml (default ~/.dsh/cordis.patch.yml; DSH_HOME trimmed, tilde-expanded, and relative paths absolutized; the home patch applies across profiles) plus local Cordis plugin <config dir>/hooks/aperture-policy.mjs. Preserves foreign YAML/comments/!!js expressions and creates one-time backups; refuses malformed YAML, non-array top-level patches, non-mapping patch entries, non-array insert values, conflicting aperture-policy rows, foreign plugin files, or symlinked/non-regular files/directories. Native plugin registers tools/pre-execute (PreToolUse) and agent/pre-step (UserPromptSubmit): tools/pre-execute extracts bash/pwsh/shell command strings or argv (-c reduced), cmd forms, path/file_paths/edits/apply_patch targets, posts to /decide, calls next() on allow, and returns a deny decision with the deny/hold/unreachable reason on deny/hold/unreachable errors (script/endpoint errors fail closed). Host-level plugin load/missing-file/loader errors may leave the gate inactive (fail open) because no host fail-closed switch is documented. agent/pre-step scans only direct human user messages (source.kind user, text blocks only) through /scan-prompt, returns reject on credential-shaped prompts without echoing them, and fails open on endpoint outage/errors by design. Profile patches, --patch overlays, project configs, and managed scopes are not modified; no managed scope is invented; Windows paths unverified."},
		},
		userPath:     func(home string) string { return dshPatchPath(home) },
		managedPaths: map[string]string{},
		install: func(path string, opts InstallOptions) (bool, error) {
			return installDshOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallDsh(path) },
		status:    func(path string) (bool, []string, error) { return dshStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "paseo", Name: "Paseo", Agents: []string{"paseo"},
			Events: []string{"agent.permission.before", "agent.message.before", "terminal.create.before", "command.run.before"}, Scopes: scopesFor("paseo"),
			Notes: []string{"Writes a local directory plugin <PASEO_HOME>/hooks/aperture-policy/ (paseo-plugin.json plus marker-identified index.server.ts) and a marker-managed aperture-policy directory-plugin entry in <PASEO_HOME>/config.json (PASEO_HOME blank counts as unset, non-blank values expand ~/ and resolve relative paths, default ~/.paseo; sets pluginsEnabled true; preserves foreign config and plugin entries and creates a one-time config.json.aperture.bak; refuses malformed JSON, unsupported version, non-object plugins/entries, conflicting aperture-policy entries, unexpected/foreign plugin files, or symlinked/non-regular files/directories). Restart the Paseo daemon to load the config source entry. The plugin declares Paseo >=0.22.4 and registers command.run.before and terminal.create.before on both v0.22.4 and current main: they post Paseo workspace setup/teardown/port commands and terminal commands to /decide and throw on deny/hold/unreachable/errors (waiting hooks fail the operation; required-plugin load/crash failures stop the daemon). On current main with decision hooks, agent.permission.before gates tool/other permission requests (allow auto-approves; deny/hold/unreachable deny with STEP_UP guidance; plan/question/mode passthrough; required plugin failures deny) and agent.message.before scans direct/queued human prompts (source user|queue) via /scan-prompt, denies credential-shaped prompts without echo, and fails open on endpoint outage/errors by design (source agent skipped). On Paseo v0.22.4, which lacks agent.message.before and treats agent.permission.before as a notification, the plugin uses the legacy agent.permission_requested event plus SDK respondToPermission for permission-request gating and has no prompt-secret gate. Paseo is a wrapper harness: these hooks do not intercept individual tool calls inside underlying agent CLIs (use each agent's own hook adapter) and only provider permission requests are gated. No managed scope is invented; Windows paths unverified."},
		},
		userPath:     func(home string) string { return paseoConfigPath(home) },
		managedPaths: map[string]string{},
		install: func(path string, opts InstallOptions) (bool, error) {
			return installPaseoOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallPaseo(path) },
		status:    func(path string) (bool, []string, error) { return paseoStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "reasonix", Name: "Reasonix", Agents: []string{"reasonix"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("reasonix"),
			Notes: []string{"Writes marker-identified flat command hooks to <Reasonix home>/settings.json (default ~/.reasonix/settings.json; Windows %APPDATA%/reasonix; REASONIX_HOME expanded/absolute override; REASONIX_STATE_HOME moves session state only, not global settings). Upstream Reasonix is archived/discontinued (final v2.61.0, 2026-11-12). Preserves foreign settings/hooks and creates a one-time <settings>.aperture.bak; refuses malformed JSON, non-object hooks, non-array PreToolUse/UserPromptSubmit values, or symlinked/non-regular files. PreToolUse uses match \"*\", timeout 5000 ms, and shell-safe base64-wrapped inline Python (POSIX sh and Windows cmd.exe); reads toolName/toolArgs (command strings or arrays with -lc reduced, cmd forms, path/file_paths/edits targets), posts to /decide, exits silently 0 on allow, writes deny/hold/unreachable reasons to stderr and exits 2 (script/endpoint errors fail closed). Reasonix blocks on exit 2 for gating events and treats timeouts/spawn errors as blocking, while other non-2 exits including shell exit 127 (missing python/script) warn/pass. UserPromptSubmit posts prompt text to /scan-prompt, writes credential-shape patterns plus vault-push guidance to stderr without echoing the prompt and exits 2, and fails open on endpoint outage/errors by design. Project .reasonix/settings.json hooks require `reasonix trust` and are not modified; no managed scope is invented; Windows paths unverified."},
		},
		userPath:     func(home string) string { return reasonixSettingsPath(home) },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installReasonixOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallReasonix(path) },
		status:    func(path string) (bool, []string, error) { return reasonixStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "trae", Name: "Trae CLI", Agents: []string{"trae"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("trae"),
			Notes: []string{"Writes Codex-format hooks to ${TRAECLI_HOME:-${TRAE_HOME:-~/.trae}/cli}/hooks.json (user scope); preserves foreign hooks/config and refuses malformed JSON. Trae CLI requires interactive hook trust review at startup (/hooks). PreToolUse uses matcher \"*\" and onFailure:block (Codex-compatible; script exits 2 on endpoint errors; host timeout/crash fail-open limit unverified) and prints nested permissionDecision:deny JSON on deny/hold/unreachable while printing {} on allow. UserPromptSubmit blocks credential-shaped prompts with decision:block without echoing and fails open on endpoint outage by design. Trae IDE hooks (~/.trae/hooks.json) and the IDE SQLCipher store are not managed/decoded."},
		},
		userPath:     func(home string) string { return traeCLIConfigFile(home) },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installTraeOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallTrae(path) },
		status:    func(path string) (bool, []string, error) { return traeStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "qoder", Name: "Qoder CLI", Agents: []string{"qoder"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("qoder"),
			Notes: []string{"Claude-Code-shaped nested hooks in ~/.qoder/settings.json (QODER_CONFIG_DIR respected); preserves foreign settings/hooks and refuses malformed JSON. PreToolUse prints nested hookSpecificOutput.permissionDecision:deny JSON on deny/hold/unreachable errors and stays silent on allow; timeout in seconds. UserPromptSubmit blocks credential-shaped prompts with exit 2 + stderr reason (no prompt echo) and fails open on endpoint outage by design. Host script errors fail open; project/local .qoder settings require folder trust."},
		},
		userPath:    func(home string) string { return filepath.Join(qoderConfigDir(home), "settings.json") },
		needsPython: true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installQoderOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallQoder(path) },
		status:    func(path string) (bool, []string, error) { return qoderStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "codebuddy", Name: "CodeBuddy Code", Agents: []string{"codebuddy"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("codebuddy"),
			Notes: []string{"Claude-Code-shaped nested hooks in ~/.codebuddy/settings.json (CODEBUDDY_CONFIG_DIR respected); preserves foreign settings/hooks and refuses malformed JSON. PreToolUse prints nested hookSpecificOutput.permissionDecision:deny JSON on deny/hold/unreachable errors and stays silent on allow (never prints allow, which would bypass permissions); timeout in seconds. UserPromptSubmit blocks credential-shaped prompts with continue:false without echoing secrets and fails open on endpoint outage by design. Host script crashes/timeouts fail open; project .codebuddy settings and hooks require folder trust."},
		},
		userPath:    func(home string) string { return filepath.Join(codebuddyConfigDir(home), "settings.json") },
		needsPython: true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installCodeBuddyOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallCodeBuddy(path) },
		status:    func(path string) (bool, []string, error) { return codebuddyStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "vibe", Name: "Mistral Vibe", Agents: []string{"vibe"},
			Events: []string{"pre_tool", "pre_agent"}, Scopes: scopesFor("vibe"),
			Notes: []string{"Managed marker block in ~/.vibe/hooks.toml (VIBE_HOME respected); preserves foreign TOML and refuses malformed marker blocks. pre_tool uses strict=true and returns flat decision:deny JSON on deny/hold/unreachable errors (native strict failure blocks too). pre_agent matches main, scans prompt for credential shapes, returns decision:deny without echoing secrets, and fails open on endpoint outage by design. Project .vibe/hooks.toml requires folder trust."},
		},
		userPath:    func(home string) string { return filepath.Join(vibeHomeDir(home), "hooks.toml") },
		needsPython: true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installVibeOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallVibe(path) },
		status:    func(path string) (bool, []string, error) { return vibeStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "zcode", Name: "ZCode", Agents: []string{"zcode"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("zcode"),
			Notes: []string{"Process hooks in ~/.zcode/cli/config.json under hooks.events; preserves foreign config and enables hooks.enabled. PreToolUse sets onError:deny and prints nested permissionDecision:deny JSON on deny/hold/unreachable errors (fail closed). UserPromptSubmit scans prompts for credential shapes and fails open on endpoint outage by design. Project zcode.json/.zcode/config.json hooks require separate workspace trust."},
		},
		userPath:    func(home string) string { return filepath.Join(home, ".zcode", "cli", "config.json") },
		needsPython: true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installZCodeOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallZCode(path) },
		status:    func(path string) (bool, []string, error) { return zcodeStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "hermes", Name: "Hermes", Agents: []string{"hermes"},
			Events: []string{"pre_tool_call", "pre_llm_call"}, Scopes: scopesFor("hermes"),
			Notes: []string{"Writes hooks.pre_tool_call and hooks.pre_llm_call entries in ~/.hermes/config.yaml (preserves foreign YAML settings/hooks). pre_tool_call sets fail_closed:true so host failures/timeouts block; generated command prints action:block JSON on deny/hold/errors. pre_llm_call scans extra.user_message and fails open on outage by design. First use may require Hermes per-hook consent unless hooks_auto_accept is set (not modified by this adapter)."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".hermes", "config.yaml") },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installHermesOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallHermes(path) },
		status:    func(path string) (bool, []string, error) { return hermesStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "muse", Name: "Muse Code", Agents: []string{"muse-code"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("muse"),
			Notes: []string{"Writes nested Claude-style PreToolUse + UserPromptSubmit hooks under hooks in ~/.config/muse/settings.json (requires schema_version:1; project .muse/hooks.json and managed files can add more). PreToolUse prints decision:block JSON on deny/hold/unreachable; UserPromptSubmit scans prompts and fails open on outage by design. Host hook timeout/crash fails open; shell-safe inline Python works with sh and cmd.exe."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".config", "muse", "settings.json") },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installMuseOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallMuse(path) },
		status:    func(path string) (bool, []string, error) { return museStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "antigravity", Name: "Antigravity", Agents: []string{"antigravity"},
			Events: []string{"PreToolUse", "PreInvocation"}, Scopes: scopesFor("antigravity"),
			Notes: []string{"Writes the aperture-policy group in ~/.gemini/config/hooks.json (shared by Antigravity App/CLI/IDE; workspace .agents/hooks.json and plugins can add more hooks). PreToolUse prints allow/ask/deny JSON exit 0; PreInvocation scans lastUserInput and terminates the turn before model call on credential-shaped prompts, failing open on outage by design. Host execution failures are fail-open; generated script prints deny JSON on reachable errors."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".gemini", "config", "hooks.json") },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installAntigravityOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallAntigravity(path) },
		status:    func(path string) (bool, []string, error) { return antigravityStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "grok", Name: "Grok Build", Agents: []string{"grok-build"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("grok"),
			Notes: []string{"Writes ~/.grok/hooks/aperture-policy.json (personal hooks are always trusted; project .grok/hooks/*.json hooks require folder trust). PreToolUse sets failClosed:true per Grok docs so host failures deny; shell-safe inline Python prints allow/deny JSON. UserPromptSubmit scans prompts and fails open on endpoint outage by design. Shell-safe inline Python works with sh and cmd.exe."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".grok", "hooks", "aperture-policy.json") },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installGrokOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallGrok(path) },
		status:    func(path string) (bool, []string, error) { return grokStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "junie", Name: "Junie CLI", Agents: []string{"junie"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("junie"),
			Notes: []string{"Writes nested Claude-style PreToolUse + UserPromptSubmit hooks in ~/.junie/config.json (project-local hooks are ignored by Junie by default). PreToolUse sets blockOnError:true + strictJsonOutput:true (fail closed); UserPromptSubmit prompt-secret prevention fails open on outage by design. Shell-safe inline Python works with sh -c and cmd /c."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".junie", "config.json") },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installJunieOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallJunie(path) },
		status:    func(path string) (bool, []string, error) { return junieStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "devin", Name: "Devin CLI", Agents: []string{"devin-cli"},
			Events: []string{"PreToolUse"}, Scopes: scopesFor("devin"),
			Notes: []string{"Writes nested Claude-style PreToolUse hooks under hooks in ~/.config/devin/config.json (timeout in seconds; matcher .* matches all tools). Host hook crash/timeout is fail-open, but generated shell-safe inline Python prints decision:block JSON on deny/hold/unreachable. UserPromptSubmit blocking behavior is not documented, so no prompt-secret gate is claimed."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".config", "devin", "config.json") },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installDevinOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallDevin(path) },
		status:    func(path string) (bool, []string, error) { return devinStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "auggie", Name: "Auggie CLI", Agents: []string{"auggie"},
			Events: []string{"PreToolUse"}, Scopes: scopesFor("auggie"),
			Notes: []string{"Writes nested Claude-style PreToolUse hooks in ~/.augment/settings.json (timeout in milliseconds; matcher .* also covers MCP tools). Host hook timeout/crash is fail-open, but generated shell-safe inline Python exits 2 on deny/hold/unreachable. PromptSubmit runs in background and cannot block, so no prompt-secret gate is claimed."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".augment", "settings.json") },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installAuggieOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallAuggie(path) },
		status:    func(path string) (bool, []string, error) { return auggieStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "crush", Name: "Crush", Agents: []string{"crush"},
			Events: []string{"PreToolUse"}, Scopes: scopesFor("crush"),
			Notes: []string{"Writes ~/.config/crush/crush.json under hooks.PreToolUse with flat hook entries and on_error:deny; shell-safe inline Python works under Crush's shell and exits 2 on deny/hold/unreachable (fail closed). Crush has no synchronous prompt-submit hook, so prompt-secret prevention is not claimed. Windows paths unverified."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".config", "crush", "crush.json") },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installCrushOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallCrush(path) },
		status:    func(path string) (bool, []string, error) { return crushStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "cline-ide", Name: "Cline IDE Extension", Agents: []string{"cline"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("cline-ide"),
			Notes: []string{"Writes extensionless executable hooks PreToolUse and UserPromptSubmit under ~/Documents/Cline/Hooks/; enable Hooks in Cline settings. Cline hooks are Unix/macOS only (Windows unsupported by host). cancel/errorMessage JSON; PreToolUse fails closed on endpoint errors, UserPromptSubmit prompt-secret hook fails open on outage by design."},
		},
		userPath:     func(home string) string { return filepath.Join(home, "Documents", "Cline", "Hooks") },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installClineIDEOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallClineIDE(path) },
		status:    func(path string) (bool, []string, error) { return clineIDEStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "kilo", Name: "Kilo Code", Agents: []string{"kilo"},
			Events: []string{"tool.execute.before"}, Scopes: scopesFor("kilo"),
			Notes: []string{"Writes ~/.config/kilo/plugin/aperture-policy.ts; Kilo CLI and VS Code extension auto-load plugin files from plugin/ via Bun. tool.execute.before throws on deny/hold/unreachable (fail closed). Host chat.message cannot reliably block prompts, so prompt-secret prevention is not claimed."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".config", "kilo", "plugin") },
		managedPaths: map[string]string{},
		install: func(path string, opts InstallOptions) (bool, error) {
			return installKiloOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallKilo(path) },
		status:    func(path string) (bool, []string, error) { return kiloStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "amp", Name: "Amp", Agents: []string{"amp"},
			Events: []string{"tool.call", "agent.start"}, Scopes: scopesFor("amp"),
			Notes: []string{"Writes ~/.config/amp/plugins/aperture-policy.ts (executed by Bun); reload configuration (`thread: reload configuration`) after install or removal. Project .amp/plugins/ with the same filename takes precedence when present. tool.call rejects fail closed on deny/hold/unreachable; agent.start cancels the turn on credential-shaped prompts and fails open on endpoint outage by design."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".config", "amp", "plugins") },
		managedPaths: map[string]string{},
		install: func(path string, opts InstallOptions) (bool, error) {
			return installAmpOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallAmp(path) },
		status:    func(path string) (bool, []string, error) { return ampStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "openhands", Name: "OpenHands", Agents: []string{"openhands"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("openhands"),
			Notes: []string{"Writes ~/.openhands/hooks.json (or preserves Claude-compatible wrapper/PascalCase layout); project .openhands/hooks.json takes precedence when present. Hook commands use base64-wrapped inline Python safe for POSIX sh and Windows cmd.exe. PreToolUse fails closed on errors; UserPromptSubmit secret prevention fails open on outage by design."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".openhands", "hooks.json") },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installOpenHandsOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallOpenHands(path) },
		status:    func(path string) (bool, []string, error) { return openhandsStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "kimi", Name: "Kimi Code CLI", Agents: []string{"kimi-code"},
			Events: []string{"PreToolUse", "UserPromptSubmit"}, Scopes: scopesFor("kimi"),
			Notes: []string{"Host hook timeouts/crashes fail open by design; PreToolUse exits 2 on deny/hold/unreachable errors; UserPromptSubmit secret prevention fails open on endpoint outage by design."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".kimi-code", "config.toml") },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installKimiOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallKimi(path) },
		status:    func(path string) (bool, []string, error) { return kimiStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "goose", Name: "Goose", Agents: []string{"goose"},
			Events: []string{"PreToolUse"}, Scopes: scopesFor("goose"),
			Notes: []string{"Hook plugin under ~/.agents/plugins/aperture-policy; PreToolUse blocks with exit 2 and on_failure:block. Host UserPromptSubmit is observation-only, so prompt-secret blocking is unavailable."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".agents", "plugins", "aperture-policy") },
		managedPaths: map[string]string{},
		needsPython:  true,
		install: func(path string, opts InstallOptions) (bool, error) {
			return installGooseOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallGoose(path) },
		status:    func(path string) (bool, []string, error) { return gooseHookStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "openclaw", Name: "OpenClaw", Agents: []string{"openclaw"},
			Events: []string{"before_tool_call", "before_agent_run"}, Scopes: scopesFor("openclaw"),
			Notes: []string{"Plugin package under ~/.openclaw/extensions; run `openclaw plugins enable aperture-policy` if an allowlist is configured, then reload. Prompt blocking requires conversation-access approval (manifest capability review or allowConversationAccess) and fails open on outage by design."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".openclaw", "extensions", "aperture-policy") },
		managedPaths: map[string]string{},
		install: func(path string, opts InstallOptions) (bool, error) {
			return installOpenClawOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallOpenClaw(path) },
		status:    func(path string) (bool, []string, error) { return openClawStatus(path) },
	},
	&adapterDef{
		info: AdapterInfo{
			ID: "pi", Name: "Pi", Agents: []string{"pi"},
			Events: []string{"tool_call", "input"}, Scopes: scopesFor("pi"),
			Notes: []string{"Extension module under ~/.pi/agent/extensions; blocked/failed tool_call handlers fail closed. input prompt-secret matches are handled with a warning and fail open on endpoint outage by design."},
		},
		userPath:     func(home string) string { return filepath.Join(home, ".pi", "agent", "extensions") },
		managedPaths: map[string]string{},
		install: func(path string, opts InstallOptions) (bool, error) {
			return installPiOpt(path, opts.Endpoint, opts.TokenFile, opts.DryRun)
		},
		uninstall: func(path string) error { return UninstallPi(path) },
		status:    func(path string) (bool, []string, error) { return piStatus(path) },
	},
}

// AllAdapters returns the registry sorted by adapter ID.
func AllAdapters() []Adapter {
	out := append([]Adapter(nil), allAdapters...)
	sort.Slice(out, func(i, j int) bool { return out[i].Info().ID < out[j].Info().ID })
	return out
}

func LookupAdapter(id string) (Adapter, bool) {
	for _, a := range AllAdapters() {
		if a.Info().ID == id {
			return a, true
		}
	}
	return nil, false
}

func SupportsScope(info AdapterInfo, scope Scope) bool {
	for _, s := range info.Scopes {
		if s == string(scope) {
			return true
		}
	}
	return false
}

func AdapterIDs() string {
	ids := make([]string, 0, len(allAdapters))
	for _, a := range AllAdapters() {
		ids = append(ids, a.Info().ID)
	}
	return strings.Join(ids, "|")
}
