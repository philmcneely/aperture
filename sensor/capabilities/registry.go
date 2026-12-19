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

func surface(agent string, live, preAction bool, verification string) Surface {
	return Surface{
		Agent:        agent,
		Forensic:     true,
		LiveCapture:  live,
		PreAction:    preAction,
		Managed:      false,
		OS:           append([]string(nil), allOS...),
		Verification: verification,
	}
}

// surfaces is the single source for local inventory and, later, generated
// coverage documentation and checkin telemetry.
var surfaces = []Surface{
	surface("claude-code", true, true, Verified),
	surface("claude-desktop", false, false, Unverified),
	surface("claude-cowork", false, false, Unverified),
	surface("codex", true, true, Verified),
	surface("cursor", false, false, Unverified),
	surface("cursor-cli", false, false, Unverified),
	surface("opencode", true, true, Verified),
	surface("gemini-cli", true, true, Verified),
	surface("copilot-cli", false, false, Verified),
	surface("vscode", false, false, Unverified),
	surface("cline", false, false, Unverified),
	surface("roo", false, false, Unverified),
	surface("cline-standalone", false, false, Unverified),
	surface("goose", false, false, Unverified),
	surface("zed", false, false, Unverified),
	surface("qwen-code", false, false, Unverified),
	surface("kiro", false, false, Unverified),
	surface("openhands", false, false, Unverified),
	surface("continue", false, false, Unverified),
	surface("amp", false, false, Unverified),
	surface("lmstudio", false, false, Unverified),
	surface("aider", false, false, Unverified),
	surface("warp", false, false, Unverified),
	surface("chatgpt-desktop", false, false, Unverified),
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
