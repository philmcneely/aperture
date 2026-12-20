// Package claudedesktop reads Claude Desktop "Code" tab + Cowork session
// metadata (per-session JSON under Application Support/Claude).
//
// These are turn-less surface shells: Code-tab sessions point at
// transcripts already ingested by the claude-code adapter (cliSessionId),
// so emitting turns here would double-count. Cowork VM sessions get the
// distinct claude-cowork slug — their transcripts live in the VM store,
// invisible to the claude-code adapter.
package claudedesktop

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "claude-desktop"

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	return paths.Resolve("claude-desktop.sessions") != "" || paths.Resolve("claude-cowork.sessions") != ""
}

type sessionMeta struct {
	SessionID      string `json:"sessionId"`
	CLISessionID   string `json:"cliSessionId"`
	Cwd            string `json:"cwd"`
	CreatedAt      int64  `json:"createdAt"`
	LastActivityAt int64  `json:"lastActivityAt"`
	Model          string `json:"model"`
	Title          string `json:"title"`
	VMProcessName  string `json:"vmProcessName"`
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	dirs := map[string]bool{}
	for _, s := range []string{"claude-desktop.sessions", "claude-cowork.sessions"} {
		for _, d := range paths.ResolveAll(s) {
			dirs[d] = true
		}
	}
	var out []contract.Session
	malformed, unreadable := 0, 0
	defer func() {
		opts.Diagnostics.AddCount("malformed-session-json", malformed, "desktop session metadata skipped")
		opts.Diagnostics.AddCount("unreadable-file", unreadable, "desktop session metadata unreadable/oversized")
	}()
	for dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			unreadable++
			continue
		}
		for _, e := range entries {
			if e.IsDir() || (!strings.HasSuffix(e.Name(), ".json") && !strings.HasSuffix(e.Name(), ".json.zst")) {
				continue
			}
			fp := filepath.Join(dir, e.Name())
			if sources.FileMTimeMS(fp) < opts.SinceMillis {
				continue
			}
			data, err := sources.ReadFileBounded(fp, 2*1024*1024)
			if err != nil {
				unreadable++
				continue
			}
			var meta sessionMeta
			if err := json.Unmarshal(data, &meta); err != nil || meta.SessionID == "" {
				malformed++
				continue
			}
			toolSlug := slug
			attr := opts.Attribution
			if meta.VMProcessName != "" {
				toolSlug = "claude-cowork"
				attr.ToolSlug = toolSlug
				attr.AgentID = toolSlug + ":default"
			}
			created := meta.CreatedAt
			if created == 0 {
				created = meta.LastActivityAt
			}
			if created == 0 {
				continue
			}
			ended := meta.LastActivityAt
			if ended == 0 {
				ended = created
			}
			// Turn-less shell: one metadata turn, zero tokens — visibility
			// without double-counting the CLI adapter's spend.
			out = append(out, contract.Session{
				SessionID:         sources.SessionID(toolSlug, meta.SessionID),
				ExternalSessionID: redact.Cap(meta.SessionID, 200),
				Attribution:       attr,
				StartedAt:         time.UnixMilli(created).UTC().Format(time.RFC3339),
				EndedAt:           time.UnixMilli(ended).UTC().Format(time.RFC3339),
				Turns: []contract.Turn{{
					TurnID: "shell", TS: time.UnixMilli(ended).UTC().Format(time.RFC3339),
					ModelSlug: meta.Model,
				}},
				Actions: []contract.ActionEvent{},
				Tags:    []string{"surface:desktop"},
			})
		}
	}
	return out, nil
}
