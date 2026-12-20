// Package chatgptdesktop reads ChatGPT desktop conversation stores.
//
// macOS: per-conversation dirs under com.openai.chat (v2 files are
// Keychain-encrypted since 1.2024.171 — opaque, but presence + mtimes
// are a faithful activity signal). Windows/legacy builds sometimes
// leave readable {title, mapping} JSON. Either way NO token data is
// local, so sessions are turn-less activity shells (billed spend is
// reconciled via provider connectors, never guessed here).
package chatgptdesktop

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

const slug = "chatgpt-desktop"

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("chatgpt-desktop.conversations") != "" }

type conversation struct {
	ID             string  `json:"id"`
	ConversationID string  `json:"conversation_id"`
	Title          string  `json:"title"`
	CreateTime     float64 `json:"create_time"`
	UpdateTime     float64 `json:"update_time"`
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	for _, root := range paths.ResolveAll("chatgpt-desktop.conversations") {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() || !strings.HasPrefix(e.Name(), "conversations") {
				continue
			}
			convDir := filepath.Join(root, e.Name())
			files, err := os.ReadDir(convDir)
			if err != nil {
				continue
			}
			for _, f := range files {
				if f.IsDir() {
					continue
				}
				fp := filepath.Join(convDir, f.Name())
				mtime := sources.FileMTimeMS(fp)
				if mtime < opts.SinceMillis {
					continue
				}
				sess := shell(fp, mtime, opts.Attribution)
				if sess != nil {
					out = append(out, *sess)
				}
				if len(out) >= 500 {
					return out, nil
				}
			}
		}
	}
	return out, nil
}

// shell builds an activity session. Readable JSON enriches id/title/
// times; opaque (encrypted) files still yield a presence+mtime shell.
func shell(fp string, mtime int64, attr contract.Attribution) *contract.Session {
	externalID := strings.TrimSuffix(filepath.Base(fp), filepath.Ext(fp))
	started := mtime
	ended := mtime
	if data, err := sources.ReadFileBounded(fp, 8*1024*1024); err == nil {
		var c conversation
		if json.Unmarshal(data, &c) == nil {
			if c.ID != "" {
				externalID = c.ID
			} else if c.ConversationID != "" {
				externalID = c.ConversationID
			}
			if c.CreateTime > 0 {
				started = int64(c.CreateTime * 1000)
			}
			if c.UpdateTime > 0 {
				ended = int64(c.UpdateTime * 1000)
			}
		}
	}
	return &contract.Session{
		SessionID:         sources.SessionID(slug, externalID),
		ExternalSessionID: redact.Cap(externalID, 200),
		Attribution:       attr,
		StartedAt:         time.UnixMilli(started).UTC().Format(time.RFC3339),
		EndedAt:           time.UnixMilli(ended).UTC().Format(time.RFC3339),
		Turns: []contract.Turn{{
			TurnID: "shell", TS: time.UnixMilli(ended).UTC().Format(time.RFC3339),
		}},
		Actions: []contract.ActionEvent{},
		Tags:    []string{"surface:desktop"},
	}
}
