// Package cursor reads Cursor IDE composer conversations from
// state.vscdb (cursorDiskKV table, composerData:<uuid> keys).
//
// Safety notes: state.vscdb can reach tens of GB. The metadata pass is a
// keyed RANGE scan (never a rowid walk over every bubble blob), values
// are length-filtered in SQL and fetched one at a time, and pathological
// giant values are skipped. Read-only open; a locked DB degrades to a
// skipped scan.
//
// Phase-1 scope: session metadata + turn rollups from composer headers.
// Tool-call extraction from bubble bodies lands with the deep adapter.
package cursor

import (
	"encoding/json"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "cursor"

const (
	maxComposerValueBytes = 12 * 1024 * 1024
	maxComposers          = 500
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("cursor.globalStorage") != "" }

type composerData struct {
	ComposerID    string `json:"composerId"`
	CreatedAt     int64  `json:"createdAt"`
	LastUpdatedAt int64  `json:"lastUpdatedAt"`
	ModelConfig   struct {
		ModelName string `json:"modelName"`
	} `json:"modelConfig"`
	ContextTokensUsed           int64 `json:"contextTokensUsed"`
	FullConversationHeadersOnly []struct {
		Type      int    `json:"type"`
		CreatedAt string `json:"createdAt"`
		BubbleID  string `json:"bubbleId"`
	} `json:"fullConversationHeadersOnly"`
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	dbPath := paths.Resolve("cursor.globalStorage")
	if dbPath == "" {
		return nil, nil
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		return nil, err
	}
	defer cleanup()

	// Keyed range scan on the unique key index — cheap even on huge stores.
	rows, err := db.Query(`
		SELECT rowid, key FROM cursorDiskKV
		WHERE key >= 'composerData:' AND key < 'composerData;'
		  AND length(value) <= ?
		ORDER BY rowid DESC LIMIT ?`, maxComposerValueBytes, maxComposers)
	if err != nil {
		return nil, err // table absent / locked: degrade, caller warns
	}
	defer rows.Close()

	var out []contract.Session
	malformed := 0
	defer func() {
		opts.Diagnostics.AddCount("malformed-cursor-row", malformed, "cursor composer rows skipped")
	}()
	for rows.Next() {
		var rowid int64
		var key string
		if err := rows.Scan(&rowid, &key); err != nil {
			malformed++
			continue
		}
		var value string
		if err := db.QueryRow(`SELECT value FROM cursorDiskKV WHERE rowid = ?`, rowid).Scan(&value); err != nil {
			malformed++
			continue
		}
		var cd composerData
		if err := json.Unmarshal([]byte(value), &cd); err != nil {
			malformed++
			continue
		}
		extID := cd.ComposerID
		if extID == "" {
			continue
		}
		updated := cd.LastUpdatedAt
		if updated < opts.SinceMillis {
			continue
		}
		created := cd.CreatedAt
		if created == 0 {
			created = updated
		}
		if created == 0 {
			continue
		}
		sess := contract.Session{
			SessionID:         sources.SessionID(slug, extID),
			ExternalSessionID: redact.Cap(extID, 200),
			Attribution:       opts.Attribution,
			StartedAt:         msToRFC3339(created),
			EndedAt:           msToRFC3339(updated),
			Turns:             []contract.Turn{},
			Actions:           []contract.ActionEvent{},
		}
		// One rollup turn per assistant bubble header (type 2); token
		// detail lives in bubble bodies (deep adapter, later slice).
		for i, h := range cd.FullConversationHeadersOnly {
			if h.Type != 2 {
				continue
			}
			ts := sources.NormalizeTS(h.CreatedAt)
			if ts == "" {
				ts = sess.EndedAt
			}
			tid := redact.Cap(h.BubbleID, 200)
			if tid == "" {
				tid = "b:" + itoa(i)
			}
			sess.Turns = append(sess.Turns, contract.Turn{
				TurnID:        tid,
				TS:            ts,
				ModelProvider: "cursor",
				ModelSlug:     cd.ModelConfig.ModelName,
			})
			if len(sess.Turns) >= 2000 {
				break
			}
		}
		if len(sess.Turns) == 0 {
			// Metadata-only session: still valuable for inventory/attribution.
			sess.Turns = append(sess.Turns, contract.Turn{
				TurnID: "rollup", TS: sess.EndedAt, ModelProvider: "cursor",
				ModelSlug: cd.ModelConfig.ModelName,
			})
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

func msToRFC3339(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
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
