// Package aider reads Aider's opt-in analytics log
// (~/.aider/analytics.jsonl, present with --analytics-log or opt-in).
//
// Each message_send event is one turn. There is no session id in the
// log, so events bucket into hourly sessions per model (pragmatic
// grouping). No tool-call detail exists in this source — turns only.
package aider

import (
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "aider"

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("aider.analytics") != "" }

type bucket struct {
	turns []contract.Turn
	start int64
	end   int64
	model string
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	fp := paths.Resolve("aider.analytics")
	if fp == "" {
		return nil, nil
	}
	if sources.FileMTimeMS(fp) < opts.SinceMillis {
		return nil, nil
	}
	buckets := map[string]*bucket{}
	var order []string

	_ = sources.EachLineWithDiagnostics(fp, opts.Diagnostics, func(m map[string]any) bool {
		if sources.Str(m, "event") != "message_send" {
			return true
		}
		t := sources.Num(m, "time")
		if t == 0 {
			return true
		}
		if t*1000 < opts.SinceMillis {
			return true
		}
		props := sources.Sub(m, "properties")
		model := sources.Str(props, "main_model")
		hour := t - (t % 3600)
		key := model + "|" + itoa64(hour)
		b, ok := buckets[key]
		if !ok {
			b = &bucket{start: hour, model: model}
			buckets[key] = b
			order = append(order, key)
		}
		if t > b.end {
			b.end = t
		}
		provider, modelSlug := splitModel(model)
		b.turns = append(b.turns, contract.Turn{
			TurnID:        redact.Cap(key+":"+itoa(len(b.turns)), 200),
			TS:            time.Unix(t, 0).UTC().Format(time.RFC3339),
			ModelProvider: provider,
			ModelSlug:     modelSlug,
			InputTokens:   sources.Num(props, "prompt_tokens"),
			OutputTokens:  sources.Num(props, "completion_tokens"),
		})
		return true
	})

	var out []contract.Session
	for _, key := range order {
		b := buckets[key]
		if len(b.turns) == 0 {
			continue
		}
		externalID := key
		out = append(out, contract.Session{
			SessionID:         sources.SessionID(slug, externalID),
			ExternalSessionID: redact.Cap(externalID, 200),
			Attribution:       opts.Attribution,
			StartedAt:         time.Unix(b.start, 0).UTC().Format(time.RFC3339),
			EndedAt:           time.Unix(b.end, 0).UTC().Format(time.RFC3339),
			Turns:             b.turns,
			Actions:           []contract.ActionEvent{},
		})
	}
	return out, nil
}

// splitModel splits litellm-style provider/model strings.
func splitModel(model string) (provider, slugName string) {
	if model == "" {
		return "", ""
	}
	if i := strings.Index(model, "/"); i > 0 {
		return model[:i], model[i+1:]
	}
	m := strings.ToLower(model)
	switch {
	case strings.HasPrefix(m, "claude"):
		return "anthropic", model
	case strings.HasPrefix(m, "gemini"):
		return "google", model
	case strings.HasPrefix(m, "gpt"), strings.HasPrefix(m, "o1"), strings.HasPrefix(m, "o3"):
		return "openai", model
	default:
		return "", model
	}
}

func itoa(n int) string { return itoa64(int64(n)) }
func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	var b [24]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
