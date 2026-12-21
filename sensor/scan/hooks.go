// Hooks + skills scanners — config-level visibility into what automation
// an agent is set up to run. Explicit sources, never a crawl; commands
// redacted on device; remote-payload-into-shell flagged for escalation.
package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/redact"
)

var remoteScriptRe = regexp.MustCompile(`(?i)\b(curl|wget)\b[^|]*\|\s*(ba|z|da|fi)?sh\b`)

const maxHookCommandChars = 300

type hookSource struct{ tool, file string }

func hookSources(home string) []hookSource {
	return []hookSource{
		{"claude-code", filepath.Join(home, ".claude", "settings.json")},
		{"claude-code", filepath.Join(home, ".claude", "settings.local.json")},
		{"cursor", filepath.Join(home, ".cursor", "hooks.json")},
		{"gemini-cli", filepath.Join(home, ".gemini", "settings.json")},
	}
}

// HooksScanResult carries observations plus a coverage counter.
type HooksScanResult struct {
	Hooks        []contract.HookObservation
	FilesScanned int
}

// hookEvent is one raw hook declaration parsed from an agent config.
type hookEvent struct {
	Tool    string
	Event   string
	Matcher string
	Command string
}

const maxParsedHookEvents = 100

// parseHookDocument parses both known hook declaration shapes:
//
//	nested: { hooks: { PreToolUse: [{ matcher, hooks: [{ command }] }] } }
//	flat:   { hooks: { beforeShellExecution: [{ command }] } }
//
// Malformed config/events/entries are skipped, matching Hooks' bounded
// best-effort scan contract. Output is bounded to maxParsedHookEvents.
func parseHookDocument(tool string, data []byte) []hookEvent {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil
	}
	raw, ok := doc["hooks"]
	if !ok {
		return nil
	}
	var events map[string]json.RawMessage
	if err := json.Unmarshal(raw, &events); err != nil {
		return nil
	}
	var out []hookEvent
	for event, value := range events {
		var entries []map[string]any
		if err := json.Unmarshal(value, &entries); err != nil {
			continue
		}
		for _, entry := range entries {
			matcher, _ := entry["matcher"].(string)
			for _, cmd := range extractCommands(entry) {
				if len(out) >= maxParsedHookEvents {
					return out
				}
				out = append(out, hookEvent{Tool: tool, Event: event, Matcher: matcher, Command: cmd})
			}
		}
	}
	return out
}

// Hooks scans known agent configs for hook declarations.
func Hooks() HooksScanResult {
	home, err := os.UserHomeDir()
	if err != nil {
		return HooksScanResult{}
	}
	res := HooksScanResult{}
	for _, src := range hookSources(home) {
		data, err := readBounded(src.file)
		if err != nil {
			continue
		}
		res.FilesScanned++
		world := worldReadable(src.file)
		for _, parsed := range parseHookDocument(src.tool, data) {
			if len(res.Hooks) >= maxParsedHookEvents {
				return res
			}
			cleaned := redact.Cap(strings.Join(strings.Fields(redact.Text(parsed.Command)), " "), maxHookCommandChars)
			if cleaned == "" {
				continue
			}
			h := contract.HookObservation{
				Tool:          src.tool,
				Event:         redact.Cap(parsed.Event, 100),
				Command:       cleaned,
				RemoteScript:  remoteScriptRe.MatchString(parsed.Command),
				WorldReadable: world,
				Source:        src.file,
				ContentHash:   hookScriptHash(parsed.Command),
			}
			if parsed.Matcher != "" {
				h.Matcher = redact.Cap(parsed.Matcher, 200)
			}
			res.Hooks = append(res.Hooks, h)
		}
	}
	return res
}

func extractCommands(entry map[string]any) []string {
	var out []string
	if cmd, ok := entry["command"].(string); ok && strings.TrimSpace(cmd) != "" {
		out = append(out, cmd)
	}
	if nested, ok := entry["hooks"].([]any); ok {
		for _, h := range nested {
			if m, ok := h.(map[string]any); ok {
				if cmd, ok := m["command"].(string); ok && strings.TrimSpace(cmd) != "" {
					out = append(out, cmd)
				}
			}
			if len(out) >= 10 {
				break
			}
		}
	}
	return out
}

type skillRoot struct {
	tool         string
	dir          string
	fileCommands bool
}

func skillRoots(home string) []skillRoot {
	return []skillRoot{
		{"claude-code", filepath.Join(home, ".claude", "skills"), false},
		{"claude-code", filepath.Join(home, ".claude", "commands"), true},
		{"cursor", filepath.Join(home, ".cursor", "skills"), false},
		{"opencode", filepath.Join(home, ".config", "opencode", "skills"), false},
		{"agents", filepath.Join(home, ".agents", "skills"), false},
	}
}

// Skills inventories installed skill packages: names + paths + a bounded
// frontmatter description. Never reads full bodies into the batch.
func Skills() []contract.SkillObservation {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var out []contract.SkillObservation
	for _, root := range skillRoots(home) {
		entries, err := os.ReadDir(root.dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if len(out) >= 200 {
				return out
			}
			p := filepath.Join(root.dir, e.Name())
			if e.IsDir() {
				mdPath := filepath.Join(p, "SKILL.md")
				hasMd := false
				desc := ""
				hash := ""
				if data, err := readSmall(mdPath, 8*1024); err == nil {
					hasMd = true
					desc = skillDescription(string(data))
					hash = fileHash(mdPath)
				}
				out = append(out, contract.SkillObservation{
					Tool: root.tool, Name: redact.Cap(e.Name(), 200), Path: p,
					HasSkillMd: hasMd, Kind: "skill", Description: desc, ContentHash: hash,
				})
			} else if root.fileCommands && strings.HasSuffix(e.Name(), ".md") {
				desc := ""
				if data, err := readSmall(p, 8*1024); err == nil {
					desc = skillDescription(string(data))
				}
				out = append(out, contract.SkillObservation{
					Tool: root.tool, Name: redact.Cap(strings.TrimSuffix(e.Name(), ".md"), 200),
					Path: p, HasSkillMd: true, Kind: "command", Description: desc,
					ContentHash: fileHash(p),
				})
			}
		}
	}
	return out
}

// skillDescription pulls the frontmatter description or first heading.
func skillDescription(body string) string {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "description:") {
			return redact.Cap(strings.TrimSpace(strings.TrimPrefix(line, "description:")), 300)
		}
		if strings.HasPrefix(line, "# ") {
			return redact.Cap(strings.TrimPrefix(line, "# "), 300)
		}
	}
	return ""
}

func readSmall(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, max)
	n, _ := f.Read(buf)
	return buf[:n], nil
}
