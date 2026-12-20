// Package codex reads OpenAI Codex CLI/Desktop session rollouts
// (~/.codex/sessions/**.jsonl).
//
// Format: session_meta / turn_context / event_msg (user_message,
// token_count) / response_item (message, function_call). function_call
// items stream BETWEEN token_count events; they buffer and attach to the
// next turn (the response that requested them). Leftovers fold into the
// final turn so the session tail is never blind. Legacy flat lines with
// `usage` are handled as a fallback.
package codex

import (
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "codex"

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("codex.sessions") != "" }

type rawCall struct{ name, input string }

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	dir := paths.Resolve("codex.sessions")
	if dir == "" {
		return nil, nil
	}
	files := sources.WalkJSONL(dir, true, 2000)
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
	var externalID, startedAt, endedAt, model, gitBranch string
	var turns []contract.Turn
	var turnCalls [][]rawCall
	var pending []rawCall
	prompts := sources.NewPromptScanner()
	turnIdx, legacyIdx := 0, 0

	flushTurn := func(ts string, input, cached, output int64) {
		tid := redact.Cap(externalID, 150) + ":tc:" + itoa(turnIdx)
		turnIdx++
		turns = append(turns, contract.Turn{
			TurnID:          tid,
			TS:              ts,
			ModelProvider:   "openai",
			ModelSlug:       model,
			InputTokens:     input,
			OutputTokens:    output,
			CacheReadTokens: cached,
		})
		turnCalls = append(turnCalls, pending)
		pending = nil
	}

	_ = sources.EachLineWithDiagnostics(fp, diag, func(m map[string]any) bool {
		ts := sources.NormalizeTS(m["timestamp"])
		if ts != "" {
			if startedAt == "" {
				startedAt = ts
			}
			endedAt = ts
		}
		if sid := sources.Str(m, "session_id"); sid != "" && externalID == "" {
			externalID = sid
		}
		payload := sources.Sub(m, "payload")
		switch sources.Str(m, "type") {
		case "session_meta":
			if payload != nil {
				if id := sources.Str(payload, "id"); id != "" {
					externalID = id
				}
				if git := sources.Sub(payload, "git"); git != nil {
					gitBranch = sources.Str(git, "branch")
				}
			}
		case "turn_context":
			if payload != nil {
				if md := sources.Str(payload, "model"); md != "" {
					model = md
				}
			}
		case "event_msg":
			if payload == nil {
				return true
			}
			if sources.Str(payload, "type") == "user_message" {
				prompts.ScanText(sources.Str(payload, "message"))
				return true
			}
			if sources.Str(payload, "type") == "token_count" && ts != "" {
				info := sources.Sub(payload, "info")
				last := sources.Sub(info, "last_token_usage")
				if last == nil {
					return true
				}
				in, cached, out := sources.Num(last, "input_tokens"), sources.Num(last, "cached_input_tokens"), sources.Num(last, "output_tokens")
				if in > 0 || out > 0 {
					// input includes cached content; split to avoid double count.
					if in >= cached {
						in -= cached
					}
					flushTurn(ts, in, cached, out)
				}
			}
		case "response_item":
			if payload == nil {
				return true
			}
			if sources.Str(payload, "type") == "function_call" {
				name := sources.Str(payload, "name")
				if name != "" && len(pending) < 40 {
					pending = append(pending, rawCall{name, codexArgs(payload["arguments"])})
				}
			}
		default:
			// Legacy flat format.
			if usage := sources.Sub(m, "usage"); usage != nil {
				in, out := sources.Num(usage, "input_tokens"), sources.Num(usage, "output_tokens")
				if in > 0 || out > 0 {
					if externalID == "" {
						externalID = strings.TrimSuffix(filepath.Base(fp), filepath.Ext(fp))
					}
					if md := sources.Str(m, "model"); md != "" {
						model = md
					}
					if ts == "" {
						return true
					}
					turns = append(turns, contract.Turn{
						TurnID:        redact.Cap(externalID, 150) + ":legacy:" + itoa(legacyIdx),
						TS:            ts,
						ModelProvider: "openai",
						ModelSlug:     model,
						InputTokens:   in,
						OutputTokens:  out,
					})
					turnCalls = append(turnCalls, nil)
					legacyIdx++
				}
			}
		}
		return true
	})

	// Leftover calls fold into the final turn — never lose the tail.
	if len(pending) > 0 && len(turnCalls) > 0 {
		last := turnCalls[len(turnCalls)-1]
		merged := append(last, pending...)
		if len(merged) > 40 {
			merged = merged[:40]
		}
		turnCalls[len(turnCalls)-1] = merged
	}
	if externalID == "" {
		externalID = strings.TrimSuffix(filepath.Base(fp), filepath.Ext(fp))
	}
	if startedAt == "" || len(turns) == 0 {
		return nil
	}

	sessionID := sources.SessionID(slug, externalID)
	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(externalID, 200),
		Attribution:       attr,
		StartedAt:         startedAt,
		EndedAt:           endedAt,
		GitBranch:         redact.Cap(gitBranch, 250),
		Turns:             turns,
		Actions:           []contract.ActionEvent{},
		PromptSecrets:     prompts.Hits(),
	}
	seq := 0
	for i := range turns {
		tc := len(turnCalls[i])
		turns[i].ToolCallCount = &tc
		for _, rc := range turnCalls[i] {
			if seq >= 5000 {
				break
			}
			kind, class, input, signals := sources.Classify(rc.name, rc.input)
			a := contract.ActionEvent{
				EventID:     sources.EventID(sessionID, turns[i].TurnID, seq),
				SessionID:   sessionID,
				TurnID:      turns[i].TurnID,
				Seq:         seq,
				TS:          turns[i].TS,
				ToolName:    redact.Cap(rc.name, 200),
				Kind:        kind,
				ToolClass:   class,
				Input:       input,
				RiskSignals: signals,
				EventType:   contract.DefaultEventType(kind),
				SourceType:  "artifact",
				Confidence:  "high",
				SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(fp, 1024)},
			}
			if kind == "fetch" {
				a.TargetHost = sources.TargetHost(input)
			}
			sess.Actions = append(sess.Actions, a)
			seq++
		}
	}
	if len(sess.Turns) > 2000 {
		sess.Turns = sess.Turns[:2000]
	}
	return sess
}

// codexArgs: arguments arrive as a JSON string (shell: {"command":[…]}).
func codexArgs(v any) string {
	s, ok := v.(string)
	if !ok {
		return sources.PrimaryInput(v)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return s
	}
	return sources.PrimaryInput(m)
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
