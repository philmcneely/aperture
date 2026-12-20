// Package goose reads Goose (Block) legacy per-session JSONL under
// ~/.local/share/goose/sessions (Windows: %APPDATA%/Block/goose/data).
// The sessions.db backend lands with the deep adapter; the JSONL store
// still exists on many installs and carries role/usage lines.
package goose

import (
	"path/filepath"
	"strings"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "goose"

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("goose.sessions") != "" }

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	dir := paths.Resolve("goose.sessions")
	if dir == "" {
		return nil, nil
	}
	files := sources.WalkJSONL(dir, false, 1000)
	var out []contract.Session
	for _, fp := range files {
		if sources.FileMTimeMS(fp) < opts.SinceMillis {
			continue
		}
		if sess := parseFile(fp, opts.Attribution, opts.Diagnostics); sess != nil {
			out = append(out, *sess)
		}
	}
	return out, nil
}

func parseFile(fp string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	externalID := strings.TrimSuffix(filepath.Base(fp), ".jsonl")
	var firstTS, lastTS, model, provider string
	var inputTotal, outputTotal int64
	var actions []contract.ActionEvent
	seq := 0

	_ = sources.EachLineWithDiagnostics(fp, diag, func(m map[string]any) bool {
		tsRaw := m["created"]
		if tsRaw == nil {
			tsRaw = m["created_at"]
		}
		if tsRaw == nil {
			tsRaw = m["timestamp"]
		}
		ts := sources.NormalizeTS(tsRaw)
		if ts != "" {
			if firstTS == "" {
				firstTS = ts
			}
			lastTS = ts
		}
		if model == "" {
			model = sources.Str(m, "model")
		}
		if provider == "" {
			provider = sources.Str(m, "provider_name")
			if provider == "" {
				provider = sources.Str(m, "provider")
			}
		}
		if usage := sources.Sub(m, "usage"); usage != nil {
			inputTotal += sources.Num(usage, "input_tokens") + sources.Num(usage, "input")
			outputTotal += sources.Num(usage, "output_tokens") + sources.Num(usage, "output")
		}
		// Assistant content blocks carry toolCall parts.
		if sources.Str(m, "role") != "assistant" {
			return true
		}
		content, _ := m["content"].([]any)
		for _, item := range content {
			block, ok := item.(map[string]any)
			if !ok || seq >= 5000 {
				continue
			}
			tc := sources.Sub(block, "toolCall")
			if tc == nil {
				tc = sources.Sub(block, "tool_call")
			}
			if tc == nil {
				continue
			}
			name := sources.Str(tc, "name")
			if name == "" {
				continue
			}
			kind, class, input, signals := sources.Classify(name, sources.PrimaryInput(tc["arguments"]))
			a := contract.ActionEvent{
				EventID:     sources.EventID(sources.SessionID(slug, externalID), "tools", seq),
				SessionID:   sources.SessionID(slug, externalID),
				Seq:         seq,
				TS:          ts,
				ToolName:    redact.Cap(name, 200),
				Kind:        kind,
				ToolClass:   class,
				Input:       input,
				RiskSignals: signals,
			}
			if a.TS == "" {
				a.TS = firstTS
			}
			actions = append(actions, a)
			seq++
		}
		return true
	})

	if firstTS == "" || (inputTotal == 0 && outputTotal == 0 && len(actions) == 0) {
		return nil
	}
	sessionID := sources.SessionID(slug, externalID)
	if provider == "" {
		provider = "unknown"
	}
	return &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(externalID, 200),
		Attribution:       attr,
		StartedAt:         firstTS,
		EndedAt:           lastTS,
		Turns: []contract.Turn{{
			TurnID:        "rollup",
			TS:            lastTS,
			ModelProvider: provider,
			ModelSlug:     model,
			InputTokens:   inputTotal,
			OutputTokens:  outputTotal,
		}},
		Actions: actions,
	}
}
