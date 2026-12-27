// Package finaladapters holds the Kiro IDE workspace-session adapter.
// Read-only, bounded, prompt-secret scanning on user text, degrade-with-skip
// on malformed data.
package finaladapters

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

// ── Kiro (globalStorage/kiro.kiroagent/workspace-sessions) ─────────────

type Kiro struct{}

func (Kiro) Slug() string   { return "kiro" }
func (Kiro) Discover() bool { return paths.Resolve("kiro.sessions") != "" }

func (Kiro) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	malformed, unreadable := 0, 0
	defer func() {
		opts.Diagnostics.AddCount("malformed-session-json", malformed, "kiro session JSON skipped")
		opts.Diagnostics.AddCount("unreadable-file", unreadable, "kiro session file skipped")
	}()
	for _, root := range paths.ResolveAll("kiro.sessions") {
		wsDirs, err := os.ReadDir(root)
		if err != nil {
			unreadable++
			continue
		}
		for _, ws := range wsDirs {
			if !ws.IsDir() {
				continue
			}
			files, _ := os.ReadDir(filepath.Join(root, ws.Name()))
			for _, f := range files {
				if f.IsDir() || (!strings.HasSuffix(f.Name(), ".json") && !strings.HasSuffix(f.Name(), ".json.zst")) ||
					f.Name() == "sessions.json" || f.Name() == "sessions.json.zst" {
					continue
				}
				fp := filepath.Join(root, ws.Name(), f.Name())
				if sources.FileMTimeMS(fp) < opts.SinceMillis {
					continue
				}
				data, err := sources.ReadFileBounded(fp, 16*1024*1024)
				if err != nil {
					unreadable++
					continue
				}
				var doc struct {
					SessionID     string `json:"sessionId"`
					SelectedModel string `json:"selectedModel"`
					History       []struct {
						Message struct {
							Role    string `json:"role"`
							Content any    `json:"content"`
						} `json:"message"`
					} `json:"history"`
				}
				if json.Unmarshal(data, &doc) != nil || len(doc.History) == 0 {
					malformed++
					continue
				}
				extID := doc.SessionID
				if extID == "" {
					extID = strings.TrimSuffix(strings.TrimSuffix(f.Name(), ".zst"), ".json")
				}
				mtime := sources.FileMTimeMS(fp)
				sess := contract.Session{
					SessionID:         sources.SessionID("kiro", extID),
					ExternalSessionID: redact.Cap(extID, 200),
					Attribution:       opts.Attribution,
					StartedAt:         time.UnixMilli(mtime).UTC().Format(time.RFC3339),
					EndedAt:           time.UnixMilli(mtime).UTC().Format(time.RFC3339),
					Turns:             []contract.Turn{{TurnID: "shell", TS: time.UnixMilli(mtime).UTC().Format(time.RFC3339), ModelSlug: doc.SelectedModel}},
					Actions:           []contract.ActionEvent{},
				}
				prompts := sources.NewPromptScanner()
				for _, h := range doc.History {
					if h.Message.Role == "user" {
						prompts.ScanText(sources.ContentText(h.Message.Content))
					}
				}
				sess.PromptSecrets = prompts.Hits()
				out = append(out, sess)
			}
		}
	}
	return out, nil
}
