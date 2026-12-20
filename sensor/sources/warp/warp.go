// Package warp reads Warp terminal agent conversations from warp.sqlite
// (agent_conversations table, conversation_data JSON blob). Read-only;
// a locked DB degrades to a skipped scan.
package warp

import (
	"encoding/json"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "warp"

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("warp.sqlite") != "" }

type convoBlob struct {
	Messages []struct {
		Role    string `json:"role"`
		Model   string `json:"model"`
		TS      any    `json:"ts"`
		Content any    `json:"content"`
	} `json:"messages"`
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	dbPath := paths.Resolve("warp.sqlite")
	if dbPath == "" {
		return nil, nil
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		return nil, err
	}
	defer cleanup()

	sinceISO := time.UnixMilli(opts.SinceMillis).UTC().Format(time.RFC3339)
	rows, err := db.Query(`
		SELECT conversation_id, conversation_data, last_modified_at
		FROM agent_conversations
		WHERE last_modified_at > ? ORDER BY last_modified_at ASC LIMIT 2000`, sinceISO)
	if err != nil {
		return nil, err // table absent/locked: degrade, caller warns
	}
	defer rows.Close()

	var out []contract.Session
	malformed := 0
	defer func() {
		opts.Diagnostics.AddCount("malformed-conversation-json", malformed, "warp conversation rows skipped")
	}()
	for rows.Next() {
		var convoID, data, lastMod string
		if err := rows.Scan(&convoID, &data, &lastMod); err != nil {
			malformed++
			continue
		}
		var blob convoBlob
		if err := json.Unmarshal([]byte(data), &blob); err != nil || len(blob.Messages) == 0 {
			malformed++
			continue
		}
		sess := contract.Session{
			SessionID:         sources.SessionID(slug, convoID),
			ExternalSessionID: redact.Cap(convoID, 200),
			Attribution:       opts.Attribution,
			Turns:             []contract.Turn{},
			Actions:           []contract.ActionEvent{},
		}
		var firstTS, lastTS string
		for i, m := range blob.Messages {
			ts := sources.NormalizeTS(m.TS)
			if ts != "" {
				if firstTS == "" {
					firstTS = ts
				}
				lastTS = ts
			}
			if m.Role != "assistant" {
				continue
			}
			if ts == "" {
				ts = sources.NormalizeTS(lastMod)
			}
			sess.Turns = append(sess.Turns, contract.Turn{
				TurnID:        redact.Cap(convoID+":"+itoa(i), 200),
				TS:            ts,
				ModelProvider: "warp",
				ModelSlug:     m.Model,
			})
			if len(sess.Turns) >= 2000 {
				break
			}
		}
		if len(sess.Turns) == 0 {
			continue
		}
		sess.StartedAt = firstTS
		if sess.StartedAt == "" {
			sess.StartedAt = sources.NormalizeTS(lastMod)
		}
		sess.EndedAt = lastTS
		if sess.StartedAt == "" {
			continue
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
