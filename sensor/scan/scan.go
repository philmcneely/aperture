// Package scan implements the sensor's discovery scanners: MCP server
// configs, plaintext credential surfaces, and installed-tool inventory.
//
// Privacy contract: read-only, best-effort, bounded. MCP observations
// carry env KEY NAMES never values; credential findings carry pattern +
// masked excerpt only. A parse failure is skipped, never thrown.
package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
)

const maxFileBytes = 512 * 1024

// McpConfigFiles lists the AI-tool config files that declare MCP servers.
func McpConfigFiles() []string {
	var out []string
	for _, slug := range []string{
		"claude-code.settings", "claude-desktop.config", "cursor.mcp",
		"opencode.config", "gemini-cli.settings", "copilot-cli.mcp", "codex.config",
	} {
		out = append(out, paths.ResolveAll(slug)...)
	}
	return out
}

type mcpEntry struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	URL     string            `json:"url"`
	Type    string            `json:"type"`
	Env     map[string]string `json:"env"`
	Headers map[string]string `json:"headers"`
}

// McpServers scans config files for MCP server declarations.
func McpServers() []contract.McpServerObservation {
	var out []contract.McpServerObservation
	seen := map[string]bool{}
	for _, file := range McpConfigFiles() {
		tool := toolForConfig(file)
		data, err := readBounded(file)
		if err != nil {
			continue
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(data, &doc); err != nil {
			continue // TOML or malformed: skip (TOML support lands with codex adapter)
		}
		servers := extractServerMap(doc)
		for name, raw := range servers {
			var e mcpEntry
			if err := json.Unmarshal(raw, &e); err != nil {
				continue
			}
			obs := contract.McpServerObservation{
				Tool:   tool,
				Name:   redact.Cap(name, 200),
				Source: file,
			}
			switch {
			case e.Command != "":
				obs.Transport = "stdio"
				obs.Command = filepath.Base(e.Command)
				obs.BinaryPath, obs.BinaryHash = resolveBinary(e.Command)
			case e.URL != "":
				obs.Transport = "http"
				if e.Type == "sse" || strings.Contains(e.Type, "sse") {
					obs.Transport = "sse"
				}
				obs.URLHost = hostOf(e.URL)
			default:
				obs.Transport = "unknown"
			}
			for k, v := range e.Env {
				obs.EnvKeys = append(obs.EnvKeys, redact.Cap(k, 200))
				if len(redact.Scan(v, 1)) > 0 {
					obs.HasInlineSecret = true
				}
			}
			for _, v := range e.Headers {
				if len(redact.Scan(v, 1)) > 0 {
					obs.HasInlineSecret = true
				}
			}
			if len(obs.EnvKeys) > 50 {
				obs.EnvKeys = obs.EnvKeys[:50]
			}
			key := obs.Tool + "|" + obs.Name + "|" + obs.Transport + "|" + obs.Command + "|" + obs.URLHost
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, obs)
			if len(out) >= 200 {
				return out
			}
		}
	}
	return out
}

// extractServerMap finds the mcpServers map in the usual config shapes:
// top-level "mcpServers" (Claude/Cursor), "mcp" (OpenCode/Gemini).
func extractServerMap(doc map[string]json.RawMessage) map[string]json.RawMessage {
	for _, key := range []string{"mcpServers", "mcp"} {
		if raw, ok := doc[key]; ok {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(raw, &m); err == nil {
				return m
			}
		}
	}
	return nil
}

func toolForConfig(file string) string {
	switch {
	case strings.Contains(file, ".claude"):
		return "claude-code"
	case strings.Contains(file, "Claude"):
		return "claude-desktop"
	case strings.Contains(file, ".cursor"):
		return "cursor"
	case strings.Contains(file, "opencode"):
		return "opencode"
	case strings.Contains(file, ".gemini"):
		return "gemini-cli"
	case strings.Contains(file, ".copilot"):
		return "copilot-cli"
	case strings.Contains(file, ".codex"):
		return "codex"
	default:
		return "unknown"
	}
}

func hostOf(url string) string {
	s := url
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	return redact.Cap(s, 253)
}

// credentialTarget is one well-known credential home.
type credentialTarget struct {
	path     string
	category string
}

// credentialTargets is explicit (no recursive crawl) so the scan is fast,
// predictable, and can't wander into source trees.
func credentialTargets(home string) []credentialTarget {
	t := []credentialTarget{
		{filepath.Join(home, ".codex", "auth.json"), "provider_cli"},
		{filepath.Join(home, ".config", "anthropic", "config.json"), "provider_cli"},
		{filepath.Join(home, ".anthropic", "config.json"), "provider_cli"},
		{filepath.Join(home, ".config", "gh", "hosts.yml"), "provider_cli"},
		{filepath.Join(home, ".config", "gcloud", "application_default_credentials.json"), "cloud_cli"},
		{filepath.Join(home, ".huggingface", "token"), "provider_cli"},
		{filepath.Join(home, ".aws", "credentials"), "cloud_cli"},
		{filepath.Join(home, ".azure", "accessTokens.json"), "cloud_cli"},
		{filepath.Join(home, ".npmrc"), "package_registry"},
		{filepath.Join(home, ".pypirc"), "package_registry"},
		{filepath.Join(home, ".docker", "config.json"), "package_registry"},
		{filepath.Join(home, ".cargo", "credentials.toml"), "package_registry"},
		{filepath.Join(home, ".netrc"), "netrc"},
		{filepath.Join(home, "_netrc"), "netrc"},
		{filepath.Join(home, ".git-credentials"), "netrc"},
		{filepath.Join(home, ".zshrc"), "shell_rc"},
		{filepath.Join(home, ".zshenv"), "shell_rc"},
		{filepath.Join(home, ".bashrc"), "shell_rc"},
		{filepath.Join(home, ".bash_profile"), "shell_rc"},
		{filepath.Join(home, ".profile"), "shell_rc"},
		{filepath.Join(home, ".env"), "env_file"},
		{filepath.Join(home, ".env.local"), "env_file"},
		{filepath.Join(home, ".envrc"), "env_file"},
	}
	return t
}

// CredentialScanResult carries exposures plus a coverage counter — a scan
// that reads 0 files on an active machine is a degradation signal.
type CredentialScanResult struct {
	Exposures    []contract.SecretExposure
	FilesScanned int
}

// Credentials scans well-known credential homes for plaintext secrets.
func Credentials() CredentialScanResult {
	home, err := os.UserHomeDir()
	if err != nil {
		return CredentialScanResult{}
	}
	res := CredentialScanResult{}
	for _, target := range credentialTargets(home) {
		data, err := readBounded(target.path)
		if err != nil {
			continue
		}
		res.FilesScanned++
		world := worldReadable(target.path)
		for _, hit := range redact.Scan(string(data), 10) {
			res.Exposures = append(res.Exposures, contract.SecretExposure{
				Source:        target.path,
				Pattern:       hit.Pattern,
				Redacted:      hit.Redacted,
				WorldReadable: world,
			})
			if len(res.Exposures) >= 60 {
				return res
			}
		}
	}
	return res
}

func worldReadable(file string) bool {
	// Unix permission bits are meaningless on Windows (ACLs govern access);
	// reporting 0o644-style bits there would flag every file. Windows ACL
	// inspection is a Phase-1 spike item (docs/WINDOWS-PATHS.md).
	if runtime.GOOS == "windows" {
		return false
	}
	st, err := os.Stat(file)
	if err != nil {
		return false
	}
	return st.Mode().Perm()&0o077 != 0
}

func readBounded(file string) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, maxFileBytes)
	n, err := f.Read(buf)
	if n == 0 {
		return nil, err
	}
	return buf[:n], nil
}
