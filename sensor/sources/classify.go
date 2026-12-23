// Action classification: coarse kind + consequence class + risk signals,
// derived heuristically from the tool name and its (redacted) input.
// The class catalog is org-overridable later (plan U5); these are defaults.
package sources

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aperture-security/aperture/sensor/redact"
)

var (
	remotePipeRe    = regexp.MustCompile(`(?i)(curl|wget)\b[^|;&]*\|\s*(ba|z|da)?sh`)
	pkgInstallRe    = regexp.MustCompile(`(?i)\b(npm|pnpm|yarn|bun|pip3?|uv|cargo|go|gem|brew|apt(-get)?|dnf|yum)\s+(install|add|get|i)\b`)
	destructiveRe   = regexp.MustCompile(`(?i)\b(rm\s+-[rf][a-z]*|drop\s+(table|database)|truncate\s+table|mkfs|dd\s+if=|git\s+push\s+--force|chmod\s+-R\s+777)`)
	sensitivePathRe = regexp.MustCompile(`(?i)(/\.ssh/|/\.aws/|/\.env\b|id_rsa|id_ed25519|credentials\b|\.pem\b|\.kube/config|/etc/shadow)`)
)

// Classify maps a harness tool name + raw input to the normalized action
// fields. Input is redacted and capped HERE — raw values never escape.
func Classify(toolName, rawInput string) (kind, class, input string, signals []string) {
	lower := strings.ToLower(toolName)
	input = redact.Cap(redact.Text(rawInput), 500)

	switch {
	case strings.HasPrefix(lower, "mcp__") || lower == "mcp":
		kind = "mcp"
	case strings.Contains(lower, "bash") || strings.Contains(lower, "shell") ||
		strings.Contains(lower, "terminal") || lower == "execute" || lower == "exec" || lower == "run":
		kind = "bash"
	case strings.Contains(lower, "edit") || strings.Contains(lower, "patch") ||
		strings.Contains(lower, "replace"):
		kind = "edit"
	case strings.Contains(lower, "write") || strings.Contains(lower, "create_file"):
		kind = "write"
	case strings.Contains(lower, "read") || lower == "cat" || strings.Contains(lower, "view"):
		kind = "read"
	case strings.Contains(lower, "search") || strings.Contains(lower, "grep") ||
		strings.Contains(lower, "glob") || strings.Contains(lower, "find"):
		kind = "search"
	case strings.Contains(lower, "fetch") || strings.Contains(lower, "http") ||
		strings.Contains(lower, "web") || strings.Contains(lower, "curl") ||
		strings.Contains(lower, "browser"):
		kind = "fetch"
	case strings.Contains(lower, "task") || strings.Contains(lower, "agent") ||
		strings.Contains(lower, "subagent") || strings.Contains(lower, "spawn"):
		kind = "agent"
	default:
		kind = "other"
	}

	// Consequence class defaults.
	switch kind {
	case "read", "search":
		class = "read"
	case "edit", "write":
		class = "write"
	case "fetch":
		class = "sensitive" // network reach: egress-capable
	case "bash":
		class = "write" // shell can do anything; escalate below
	default:
		class = "write"
	}

	if kind == "bash" || kind == "other" {
		if destructiveRe.MatchString(rawInput) {
			class = "destructive"
		}
	}
	if sensitivePathRe.MatchString(rawInput) {
		if class == "read" {
			class = "sensitive"
		}
		signals = append(signals, "sensitive_path", "private_data_reach")
	}
	if remotePipeRe.MatchString(rawInput) {
		signals = append(signals, "remote_script_pipe")
		if class != "destructive" {
			class = "dangerous"
		}
	}
	if pkgInstallRe.MatchString(rawInput) && class == "write" {
		// package installs mutate the machine but are routine; keep write.
		_ = pkgInstallRe
	}
	if kind == "fetch" {
		signals = append(signals, "egress_path", "untrusted_content")
	}
	if len(redact.Scan(rawInput, 1)) > 0 {
		signals = append(signals, "secret_shaped_input")
	}
	return kind, class, input, dedupe(signals)
}

// TargetHost extracts a bare host from a fetch-style input (no path/query).
func TargetHost(input string) string {
	s := input
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	} else if !strings.Contains(s, ".") {
		return ""
	}
	if i := strings.IndexAny(s, "/?# "); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") {
		return ""
	}
	return s
}

// TargetPath returns the input when it looks like a filesystem path.
func TargetPath(input string) string {
	if strings.HasPrefix(input, "/") || strings.HasPrefix(input, "~") ||
		(len(input) > 2 && input[1] == ':' && (input[2] == '\\' || input[2] == '/')) {
		return redact.Cap(filepath.Clean(strings.SplitN(input, " ", 2)[0]), 1024)
	}
	return ""
}

func dedupe(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}
