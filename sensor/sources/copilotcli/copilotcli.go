// Package copilotcli reads GitHub Copilot CLI session state
// (~/.copilot/session-state/<uuid>/events.jsonl).
//
// Format: session.start (context: cwd/repository/branch), user.message,
// assistant.message (toolRequests), session.shutdown (modelMetrics with
// per-model token totals). Per-turn tokens aren't emitted — each model's
// shutdown roll-up becomes one synthetic turn with real totals.
package copilotcli

import (
	"path/filepath"
	"strings"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "copilot-cli"

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("copilot-cli.sessions") != "" }

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	dir := paths.Resolve("copilot-cli.sessions")
	if dir == "" {
		return nil, nil
	}
	files := sources.WalkJSONL(dir, false, 1000)
	var out []contract.Session
	for _, fp := range files {
		base := filepath.Base(fp)
		if base != "events.jsonl" && base != "events.jsonl.zst" {
			continue
		}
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
	externalID := filepath.Base(filepath.Dir(fp))
	var firstTS, lastTS, gitBranch, repoRemote string
	var actions []contract.ActionEvent
	shutdownMetrics := map[string]any{}
	seq := 0

	_ = sources.EachLineWithDiagnostics(fp, diag, func(m map[string]any) bool {
		ts := sources.NormalizeTS(m["timestamp"])
		if ts != "" {
			if firstTS == "" {
				firstTS = ts
			}
			lastTS = ts
		}
		data := sources.Sub(m, "data")
		switch sources.Str(m, "type") {
		case "session.start":
			if ctx := sources.Sub(data, "context"); ctx != nil {
				gitBranch = sources.Str(ctx, "branch")
				repoRemote = sources.Str(ctx, "repository")
			}
		case "assistant.message":
			reqs, _ := data["toolRequests"].([]any)
			for _, r := range reqs {
				req, ok := r.(map[string]any)
				if !ok || seq >= 5000 {
					continue
				}
				name := sources.Str(req, "name")
				if name == "" {
					name = sources.Str(req, "toolName")
				}
				if name == "" {
					continue
				}
				kind, class, input, signals := sources.Classify(name, sources.PrimaryInput(req["arguments"]))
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
				if kind == "fetch" {
					a.TargetHost = sources.TargetHost(input)
				}
				actions = append(actions, a)
				seq++
			}
		case "session.shutdown":
			if mm := sources.Sub(data, "modelMetrics"); mm != nil {
				shutdownMetrics = mm
			}
		}
		return true
	})

	if firstTS == "" {
		return nil
	}
	sessionID := sources.SessionID(slug, externalID)
	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(externalID, 200),
		Attribution:       attr,
		StartedAt:         firstTS,
		EndedAt:           lastTS,
		GitBranch:         redact.Cap(gitBranch, 250),
		RepoRemote:        redact.Cap(repoRemote, 500),
		Turns:             []contract.Turn{},
		Actions:           actions,
	}
	for model, raw := range shutdownMetrics {
		metrics, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		usage := sources.Sub(metrics, "usage")
		if usage == nil {
			continue
		}
		sess.Turns = append(sess.Turns, contract.Turn{
			TurnID:           redact.Cap(externalID+":"+model, 200),
			TS:               lastTS,
			ModelProvider:    providerForModel(model),
			ModelSlug:        model,
			InputTokens:      sources.Num(usage, "inputTokens"),
			OutputTokens:     sources.Num(usage, "outputTokens"),
			CacheReadTokens:  sources.Num(usage, "cacheReadTokens"),
			CacheWriteTokens: sources.Num(usage, "cacheWriteTokens"),
		})
	}
	if len(sess.Turns) == 0 {
		// No shutdown roll-up (session still running): metadata-only turn.
		sess.Turns = append(sess.Turns, contract.Turn{TurnID: "rollup", TS: lastTS})
	}
	return sess
}

func providerForModel(model string) string {
	l := strings.ToLower(model)
	switch {
	case strings.HasPrefix(l, "claude"):
		return "anthropic"
	case strings.HasPrefix(l, "gemini"):
		return "google"
	default:
		return "openai"
	}
}
