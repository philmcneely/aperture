// Package capabilities is the endpoint coverage registry. It records what
// Aperture can do for each supported agent without implying that a product
// name means every host or mode is covered.
package capabilities

// Surface is one supported agent's declared endpoint capabilities.
type Surface struct {
	Agent        string   `json:"agent"`
	Forensic     bool     `json:"forensic"`
	LiveCapture  bool     `json:"liveCapture"`
	PreAction    bool     `json:"preAction"`
	Managed      bool     `json:"managed"`
	OS           []string `json:"os"`
	Verification string   `json:"verification"` // verified | unverified
}

const (
	Verified   = "verified"
	Unverified = "unverified"
)

var allOS = []string{"darwin", "linux", "windows"}

func surface(agent string, forensic, live, preAction, managed bool, verification string) Surface {
	return Surface{
		Agent:        agent,
		Forensic:     forensic,
		LiveCapture:  live,
		PreAction:    preAction,
		Managed:      managed,
		OS:           append([]string(nil), allOS...),
		Verification: verification,
	}
}

// surfaces is the single source for local inventory and, later, generated
// coverage documentation and checkin telemetry.
var surfaces = []Surface{
	surface("claude-code", true, true, true, true, Verified),
	surface("claude-desktop", true, false, false, false, Unverified),
	surface("claude-cowork", true, false, false, false, Unverified),
	surface("codex", true, true, true, false, Verified),
	surface("cursor", true, true, true, true, Unverified),
	surface("cursor-cli", true, false, false, false, Unverified),
	surface("opencode", true, true, true, false, Verified),
	surface("gemini-cli", true, true, true, true, Verified),
	surface("copilot-cli", true, true, true, true, Verified),
	surface("vscode", true, true, true, true, Unverified),
	surface("cline", true, false, false, false, Unverified),
	surface("roo", true, false, false, false, Unverified),
	surface("cline-standalone", true, false, false, false, Unverified),
	surface("goose", true, false, false, false, Unverified),
	surface("zed", true, false, false, false, Unverified),
	surface("qwen-code", true, true, true, true, Unverified),
	surface("kiro", true, false, false, false, Unverified),
	surface("openhands", true, false, false, false, Unverified),
	surface("continue", true, false, false, false, Unverified),
	surface("amp", true, false, false, false, Unverified),
	surface("lmstudio", true, false, false, false, Unverified),
	surface("aider", true, false, false, false, Unverified),
	surface("warp", true, false, false, false, Unverified),
	surface("chatgpt-desktop", true, false, false, false, Unverified),
	surface("windsurf", false, true, true, true, Unverified),
}

// All returns a copy of the complete supported surface registry.
func All() []Surface {
	out := make([]Surface, len(surfaces))
	for i, s := range surfaces {
		out[i] = s
		out[i].OS = append([]string(nil), s.OS...)
	}
	return out
}

// Lookup resolves one agent slug.
func Lookup(agent string) (Surface, bool) {
	for _, s := range surfaces {
		if s.Agent == agent {
			copied := s
			copied.OS = append([]string(nil), s.OS...)
			return copied, true
		}
	}
	return Surface{}, false
}
