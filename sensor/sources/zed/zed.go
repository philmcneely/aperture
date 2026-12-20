// Package zed reads Zed agent-panel threads from threads.db. The data
// BLOB is the thread document as zstd-compressed JSON (data_type='zstd';
// older rows are plain 'json').
//
// Token semantics: request_token_usage covers user-message-keyed
// requests; cumulative_token_usage includes the rest — a remainder turn
// tops up to the exact cumulative total (never double-counts).
package zed

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "zed"

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("zed.threads") != "" }

type threadDoc struct {
	Model struct {
		Provider string `json:"provider"`
		Model    string `json:"model"`
	} `json:"model"`
	RequestTokenUsage    map[string]map[string]any `json:"request_token_usage"`
	CumulativeTokenUsage map[string]any            `json:"cumulative_token_usage"`
}

var zstdDecoder *zstd.Decoder

func init() {
	zstdDecoder, _ = zstd.NewReader(nil, zstd.WithDecoderMaxMemory(64<<20))
}

func decode(data []byte, dataType string) ([]byte, error) {
	if dataType != "zstd" {
		return data, nil
	}
	return zstdDecoder.DecodeAll(data, nil)
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	dbPath := paths.Resolve("zed.threads")
	if dbPath == "" {
		return nil, nil
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		return nil, err
	}
	defer cleanup()

	rows, err := db.Query(`
		SELECT id, updated_at, created_at, data_type, data
		FROM threads ORDER BY updated_at ASC LIMIT 2000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []contract.Session
	decodeFailed, malformedJSON := 0, 0
	defer func() {
		opts.Diagnostics.AddCount("zstd-decode-failed", decodeFailed, "compressed thread blobs skipped")
		opts.Diagnostics.AddCount("malformed-thread-json", malformedJSON, "thread JSON blobs skipped")
	}()
	for rows.Next() {
		var id string
		var updated, created, dataType sql.NullString
		var data []byte
		if err := rows.Scan(&id, &updated, &created, &dataType, &data); err != nil || len(data) == 0 {
			continue
		}
		updatedTS := sources.NormalizeTS(updated.String)
		if updatedTS == "" {
			updatedTS = sources.NormalizeTS(created.String)
		}
		if updatedTS == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339, updatedTS); err == nil && t.UnixMilli() < opts.SinceMillis {
			continue
		}
		raw, err := decode(data, dataType.String)
		if err != nil {
			decodeFailed++
			continue // corrupt/oversized blob: skip, never fatal
		}
		var doc threadDoc
		if err := json.Unmarshal(raw, &doc); err != nil {
			malformedJSON++
			continue
		}
		sess := contract.Session{
			SessionID:         sources.SessionID(slug, id),
			ExternalSessionID: redact.Cap(id, 200),
			Attribution:       opts.Attribution,
			StartedAt:         sources.NormalizeTS(created.String),
			EndedAt:           updatedTS,
			Turns:             []contract.Turn{},
			Actions:           []contract.ActionEvent{},
		}
		if sess.StartedAt == "" {
			sess.StartedAt = updatedTS
		}
		acc := map[string]int64{}
		for key, u := range doc.RequestTokenUsage {
			if usageSum(u) == 0 {
				continue
			}
			sess.Turns = append(sess.Turns, usageTurn(id+":"+key, updatedTS, doc, u))
			for k, v := range u {
				acc[k] += toInt(v)
			}
		}
		// Remainder tops up to the exact cumulative total.
		if c := doc.CumulativeTokenUsage; c != nil {
			rem := map[string]any{}
			nonzero := false
			for _, k := range []string{"input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"} {
				d := toInt(c[k]) - acc[k]
				if d < 0 {
					d = 0
				}
				if d > 0 {
					nonzero = true
				}
				rem[k] = float64(d)
			}
			if nonzero {
				sess.Turns = append(sess.Turns, usageTurn(id+":remainder", updatedTS, doc, rem))
			}
		}
		if len(sess.Turns) == 0 {
			continue
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

func usageTurn(turnID, ts string, doc threadDoc, u map[string]any) contract.Turn {
	return contract.Turn{
		TurnID:           redact.Cap(turnID, 200),
		TS:               ts,
		ModelProvider:    doc.Model.Provider,
		ModelSlug:        doc.Model.Model,
		InputTokens:      toInt(u["input_tokens"]),
		OutputTokens:     toInt(u["output_tokens"]),
		CacheReadTokens:  toInt(u["cache_read_input_tokens"]),
		CacheWriteTokens: toInt(u["cache_creation_input_tokens"]),
	}
}

func toInt(v any) int64 {
	if f, ok := v.(float64); ok && f >= 0 {
		return int64(f)
	}
	return 0
}

func usageSum(u map[string]any) int64 {
	var n int64
	for _, v := range u {
		n += toInt(v)
	}
	return n
}
