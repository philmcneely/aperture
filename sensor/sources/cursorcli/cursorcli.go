// Package cursorcli reads Cursor CLI / background-agent chat stores:
// ~/.cursor/chats/<workspace-md5>/<chat-uuid>/store.db.
//
// blobs: mix of protobuf frames (skipped) and plain-JSON {role, content}
// messages. meta key '0': hex-encoded JSON {agentId, name, mode,
// createdAt, lastUsedModel}. No local token data — shells; prompt-secret
// scanning applies to user content.
package cursorcli

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "cursor-cli"

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("cursor.chats") != "" }

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	root := paths.Resolve("cursor.chats")
	if root == "" {
		return nil, nil
	}
	var out []contract.Session
	wsEntries, err := os.ReadDir(root)
	if err != nil {
		return nil, nil
	}
	for _, ws := range wsEntries {
		if !ws.IsDir() {
			continue
		}
		chats, err := os.ReadDir(filepath.Join(root, ws.Name()))
		if err != nil {
			continue
		}
		for _, chat := range chats {
			if !chat.IsDir() {
				continue
			}
			store := filepath.Join(root, ws.Name(), chat.Name(), "store.db")
			if sources.FileMTimeMS(store) < opts.SinceMillis {
				continue
			}
			if sess := parseStore(store, chat.Name(), opts.Attribution, opts.Diagnostics); sess != nil {
				out = append(out, *sess)
			}
			if len(out) >= 500 {
				return out, nil
			}
		}
	}
	return out, nil
}

func parseStore(store, chatID string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	db, cleanup, err := sqlitesafe.Open(store, sqlitesafe.DefaultOptions())
	if err != nil {
		diag.AddCount("chat-store-open-failed", 1, "cursor chat store unavailable")
		return nil
	}
	defer cleanup()

	var meta struct {
		CreatedAt     int64  `json:"createdAt"`
		LastUsedModel string `json:"lastUsedModel"`
		Mode          string `json:"mode"`
	}
	var metaHex string
	if err := db.QueryRow(`SELECT value FROM meta WHERE key = '0'`).Scan(&metaHex); err == nil {
		if raw, err := hex.DecodeString(metaHex); err == nil {
			_ = json.Unmarshal(raw, &meta)
		}
	}

	rows, err := db.Query(`SELECT data FROM blobs LIMIT 5000`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	prompts := sources.NewPromptScanner()
	userMsgs, agentMsgs := 0, 0
	for rows.Next() {
		var data []byte
		if rows.Scan(&data) != nil {
			continue
		}
		var msg struct {
			Role    string `json:"role"`
			Content any    `json:"content"`
		}
		if json.Unmarshal(data, &msg) != nil {
			continue // protobuf frame
		}
		switch msg.Role {
		case "user":
			userMsgs++
			text := ""
			if s, ok := msg.Content.(string); ok {
				text = s
			}
			prompts.ScanText(text)
		case "assistant":
			agentMsgs++
		}
	}
	if userMsgs == 0 && agentMsgs == 0 {
		return nil
	}
	mtime := sources.FileMTimeMS(store)
	created := meta.CreatedAt
	if created == 0 {
		created = mtime
	}
	sess := &contract.Session{
		SessionID:         sources.SessionID(slug, chatID),
		ExternalSessionID: redact.Cap(chatID, 200),
		Attribution:       attr,
		StartedAt:         time.UnixMilli(created).UTC().Format(time.RFC3339),
		EndedAt:           time.UnixMilli(mtime).UTC().Format(time.RFC3339),
		Turns: []contract.Turn{{
			TurnID: "shell", TS: time.UnixMilli(mtime).UTC().Format(time.RFC3339),
			ModelSlug: meta.LastUsedModel,
		}},
		Actions:       []contract.ActionEvent{},
		PromptSecrets: prompts.Hits(),
	}
	if meta.LastUsedModel != "" {
		sess.Tags = []string{"model:" + redact.Cap(meta.LastUsedModel, 150)}
	}
	return sess
}
