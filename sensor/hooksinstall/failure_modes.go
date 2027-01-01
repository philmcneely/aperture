package hooksinstall

import "runtime"

// Host hook failure modes describe what happens at the host level when a hook
// process times out, crashes, or cannot be loaded. Script-level behavior is
// documented separately in each adapter's notes.
const (
	HostHookFailClosed       = "fail-closed"
	HostHookFailOpenTimeout  = "fail-open-timeout"
	HostHookFailOpenCrash    = "fail-open-crash"
	HostHookReleaseDependent = "release-dependent"
	HostHookUnknown          = "unknown"

	PromptHookBlocks         = "blocks"
	PromptHookFailOpenOutage = "fail-open-outage"
	PromptHookUnsupported    = "unsupported"

	WindowsHookTested      = "tested"
	WindowsHookUnverified  = "unverified"
	WindowsHookUnsupported = "unsupported"
)

type adapterFailureModeSet struct {
	host    string
	prompt  string
	windows string
}

// adapterFailureModes is the single source of truth for the hook failure-mode
// matrix docs and operator advisories. Every adapter must be listed here.
var adapterFailureModes = map[string]adapterFailureModeSet{
	"claude":           {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"codex":            {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"droid":            {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"gemini":           {host: HostHookFailOpenTimeout, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"opencode":         {host: HostHookFailClosed, prompt: PromptHookUnsupported, windows: WindowsHookUnverified},
	"cursor":           {host: HostHookUnknown, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"copilot":          {host: HostHookFailClosed, prompt: PromptHookUnsupported, windows: WindowsHookUnverified},
	"windsurf":         {host: HostHookUnknown, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"qwen":             {host: HostHookReleaseDependent, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"cline":            {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"kiro":             {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"omp":              {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"codewhale":        {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"jcode":            {host: HostHookFailOpenTimeout, prompt: PromptHookUnsupported, windows: WindowsHookUnverified},
	"minimax":          {host: HostHookFailOpenTimeout, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"iflow":            {host: HostHookFailOpenTimeout, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"freehand":         {host: HostHookFailClosed, prompt: PromptHookUnsupported, windows: WindowsHookUnverified},
	"tau":              {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"open-interpreter": {host: HostHookReleaseDependent, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"mimo":             {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"letta":            {host: HostHookFailOpenTimeout, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"dsh":              {host: HostHookFailOpenCrash, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"paseo":            {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"reasonix":         {host: HostHookFailOpenCrash, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"trae":             {host: HostHookUnknown, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"qoder":            {host: HostHookFailOpenCrash, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"codebuddy":        {host: HostHookFailOpenTimeout, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"vibe":             {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"zcode":            {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"hermes":           {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"muse":             {host: HostHookFailOpenTimeout, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"antigravity":      {host: HostHookFailOpenCrash, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"grok":             {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"junie":            {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"devin":            {host: HostHookFailOpenTimeout, prompt: PromptHookUnsupported, windows: WindowsHookUnverified},
	"auggie":           {host: HostHookFailOpenTimeout, prompt: PromptHookUnsupported, windows: WindowsHookUnverified},
	"crush":            {host: HostHookFailClosed, prompt: PromptHookUnsupported, windows: WindowsHookUnverified},
	"cline-ide":        {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnsupported},
	"kilo":             {host: HostHookFailClosed, prompt: PromptHookUnsupported, windows: WindowsHookUnverified},
	"amp":              {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"openhands":        {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"kimi":             {host: HostHookFailOpenTimeout, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"goose":            {host: HostHookFailClosed, prompt: PromptHookUnsupported, windows: WindowsHookUnverified},
	"openclaw":         {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
	"pi":               {host: HostHookFailClosed, prompt: PromptHookFailOpenOutage, windows: WindowsHookUnverified},
}

func init() {
	seen := map[string]bool{}
	for _, a := range allAdapters {
		def, ok := a.(*adapterDef)
		if !ok {
			panic("hooksinstall: adapter is not an adapterDef")
		}
		id := def.info.ID
		modes, ok := adapterFailureModes[id]
		if !ok {
			panic("hooksinstall: missing failure-mode metadata for adapter " + id)
		}
		if !validFailureModes(modes) {
			panic("hooksinstall: invalid failure-mode metadata for adapter " + id)
		}
		def.info.HostHookFailureMode = modes.host
		def.info.PromptHookFailureMode = modes.prompt
		def.info.WindowsHookExecution = modes.windows
		seen[id] = true
	}
	for id := range adapterFailureModes {
		if !seen[id] {
			panic("hooksinstall: failure-mode metadata for unknown adapter " + id)
		}
	}
}

func validFailureModes(m adapterFailureModeSet) bool {
	switch m.host {
	case HostHookFailClosed, HostHookFailOpenTimeout, HostHookFailOpenCrash, HostHookReleaseDependent, HostHookUnknown:
	default:
		return false
	}
	switch m.prompt {
	case PromptHookBlocks, PromptHookFailOpenOutage, PromptHookUnsupported:
	default:
		return false
	}
	switch m.windows {
	case WindowsHookTested, WindowsHookUnverified, WindowsHookUnsupported:
	default:
		return false
	}
	return true
}

// FailureModeAdvisories returns operator-visible limitations for an installed
// adapter on the current OS. The strings are intentionally content-free.
func FailureModeAdvisories(info AdapterInfo) []string {
	return failureModeAdvisories(info, runtime.GOOS)
}

func failureModeAdvisories(info AdapterInfo, goos string) []string {
	var out []string
	switch info.HostHookFailureMode {
	case HostHookFailOpenTimeout:
		out = append(out, "host hook timeout/crash failures are fail-open; tool gating may be bypassed if a hook times out or crashes")
	case HostHookFailOpenCrash:
		out = append(out, "host hook crash/loader/runtime failures are fail-open; tool gating may be inactive if the hook fails")
	case HostHookReleaseDependent:
		out = append(out, "host hook failure behavior is release-dependent; verify fail-closed behavior for the installed host version")
	case HostHookUnknown:
		out = append(out, "host hook timeout/crash failure behavior is unknown/unverified; verify before relying on enforcement")
	}
	switch info.PromptHookFailureMode {
	case PromptHookFailOpenOutage:
		out = append(out, "prompt-secret hook fails open on endpoint outage by design")
	case PromptHookUnsupported:
		out = append(out, "no prompt-secret blocking gate is claimed for this host")
	}
	if goos == "windows" {
		switch info.WindowsHookExecution {
		case WindowsHookUnsupported:
			out = append(out, "Windows hook execution is unsupported by this host")
		case WindowsHookUnverified:
			out = append(out, "Windows hook execution is unverified")
		}
	}
	return out
}
