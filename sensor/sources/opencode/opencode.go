// Package opencode reads OpenCode's SQLite store (session/message/part)
// and normalizes sessions + action-grain tool events. Read-only: the DB
// is opened with mode=ro; a busy/locked DB degrades to a skipped scan.
package opencode

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "opencode"

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("opencode.db") != "" }

type msgData struct {
	Role string `json:"role"`
	Time struct {
		Created int64 `json:"created"`
	} `json:"time"`
	Model struct {
		ProviderID string `json:"providerID"`
		ModelID    string `json:"modelID"`
	} `json:"model"`
	Tokens struct {
		Input     int64 `json:"input"`
		Output    int64 `json:"output"`
		CacheRead int64 `json:"cache"`
	} `json:"tokens"`
}

type partData struct {
	Type  string `json:"type"`
	Tool  string `json:"tool"`
	State struct {
		Status string          `json:"status"`
		Input  json.RawMessage `json:"input"`
		Time   struct {
			Start int64 `json:"start"`
		} `json:"time"`
	} `json:"state"`
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	dbPath := paths.Resolve("opencode.db")
	if dbPath == "" {
		return nil, nil
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		return nil, fmt.Errorf("opencode: open: %w", err)
	}
	defer cleanup()

	rows, err := db.Query(`
		SELECT id, directory, agent, time_created, time_updated,
		       tokens_input, tokens_output, tokens_cache_read, tokens_cache_write
		FROM session
		WHERE time_updated >= ? AND parent_id IS NULL
		ORDER BY time_updated DESC LIMIT 200`, opts.SinceMillis)
	if err != nil {
		return nil, fmt.Errorf("opencode: sessions: %w", err)
	}
	defer rows.Close()

	var out []contract.Session
	malformedRows, actionErrors := 0, 0
	defer func() {
		opts.Diagnostics.AddCount("malformed-session-row", malformedRows, "opencode session rows skipped")
		opts.Diagnostics.AddCount("action-query-failed", actionErrors, "opencode action query failed")
	}()
	for rows.Next() {
		var id, dir string
		var agent sql.NullString
		var created, updated, tin, tout, tcr, tcw int64
		if err := rows.Scan(&id, &dir, &agent, &created, &updated, &tin, &tout, &tcr, &tcw); err != nil {
			malformedRows++
			continue // malformed row: skip, never fatal
		}
		attr := opts.Attribution
		if agent.Valid && agent.String != "" {
			attr.AgentID = slug + ":" + agent.String
		}
		sess := contract.Session{
			SessionID:         sources.SessionID(slug, id),
			ExternalSessionID: id,
			Attribution:       attr,
			StartedAt:         msToRFC3339(created),
			EndedAt:           msToRFC3339(updated),
			Turns: []contract.Turn{{
				TurnID:           "session_rollup",
				TS:               msToRFC3339(updated),
				InputTokens:      tin,
				OutputTokens:     tout,
				CacheReadTokens:  tcr,
				CacheWriteTokens: tcw,
			}},
			Actions: []contract.ActionEvent{},
		}
		actions, toolCount, err := scanActions(db, id, sess.SessionID, attr)
		if err == nil {
			if len(actions) > 5000 {
				actions = actions[:5000]
			}
			sess.Actions = actions
			sess.Turns[0].ToolCallCount = &toolCount
		} else {
			actionErrors++
		}
		sess.PromptSecrets = scanPromptSecrets(db, id)
		out = append(out, sess)
	}
	return out, rows.Err()
}

// scanPromptSecrets scans USER-message text parts in memory (privacy
// invariant: only redacted evidence leaves). User parts are identified
// by joining part → message and filtering role=user; text parts carry
// {"type":"text","text":"…"}.
func scanPromptSecrets(db *sql.DB, extSessionID string) []contract.PromptSecretHit {
	rows, err := db.Query(`
		SELECT p.data FROM part p
		JOIN message m ON p.message_id = m.id
		WHERE p.session_id = ? AND m.data LIKE '%"role":"user"%'
		ORDER BY p.time_created, p.id LIMIT 2000`, extSessionID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	scanner := sources.NewPromptScanner()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var p struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if json.Unmarshal([]byte(raw), &p) != nil || p.Type != "text" {
			continue
		}
		scanner.ScanText(p.Text)
	}
	return scanner.Hits()
}

func scanActions(db *sql.DB, extSessionID, sessionID string, attr contract.Attribution) ([]contract.ActionEvent, int, error) {
	rows, err := db.Query(`
		SELECT p.data, p.time_created FROM part p
		WHERE p.session_id = ? ORDER BY p.time_created, p.id LIMIT 5000`, extSessionID)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var actions []contract.ActionEvent
	seq := 0
	for rows.Next() {
		var raw string
		var ts int64
		if err := rows.Scan(&raw, &ts); err != nil {
			continue
		}
		var p partData
		if err := json.Unmarshal([]byte(raw), &p); err != nil || p.Type != "tool" {
			continue
		}
		rawInput := primaryInput(p.Tool, p.State.Input)
		kind, class, input, signals := sources.Classify(p.Tool, rawInput)
		a := contract.ActionEvent{
			EventID:     sources.EventID(sessionID, "parts", seq),
			SessionID:   sessionID,
			Seq:         seq,
			TS:          msToRFC3339(ts),
			ToolName:    redact.Cap(p.Tool, 200),
			Kind:        kind,
			ToolClass:   class,
			Input:       input,
			RiskSignals: signals,
		}
		if kind == "fetch" {
			a.TargetHost = sources.TargetHost(input)
		}
		if kind == "read" || kind == "edit" || kind == "write" {
			a.TargetPath = sources.TargetPath(input)
		}
		actions = append(actions, a)
		seq++
	}
	return actions, seq, rows.Err()
}

// primaryInput extracts the bounded scalar argument for a tool call:
// command for shells, filePath for file tools, url for fetches, pattern
// for searches. Raw values are redacted downstream, never here.
func primaryInput(tool string, raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return ""
	}
	for _, key := range []string{"command", "filePath", "path", "url", "pattern", "query", "prompt", "description"} {
		if v, ok := m[key]; ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

func msToRFC3339(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}
