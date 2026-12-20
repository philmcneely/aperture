// Package geminicli reads Gemini CLI chat sessions
// (~/.gemini/tmp/<project_hash>/chats/session-*.jsonl or legacy .json).
//
// Token semantics: `input` INCLUDES cached content — subtract `cached`
// and report it as cache-read to avoid double counting; `thoughts` are
// billed as output and fold into outputTokens. message_update lines
// backfill tokens after the fact, so the adapter re-parses changed files
// (mtime cursor) and deterministic ids make re-ingest idempotent.
package geminicli

import (
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "gemini-cli"

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("gemini-cli.chats") != "" }

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	dir := paths.Resolve("gemini-cli.chats")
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

type gemMsg struct {
	Type      string         `json:"type"`
	ID        string         `json:"id"`
	Timestamp string         `json:"timestamp"`
	Model     string         `json:"model"`
	Content   any            `json:"content"`
	Tokens    map[string]any `json:"tokens"`
}

func parseFile(fp string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	var externalID, startTime string
	var messages []gemMsg
	tokenUpdates := map[string]map[string]any{}

	if strings.HasSuffix(fp, ".json") || strings.HasSuffix(fp, ".json.zst") {
		data, err := sources.ReadFileBounded(fp, 16*1024*1024)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "gemini session file skipped")
			return nil
		}
		var doc struct {
			SessionID string   `json:"sessionId"`
			StartTime string   `json:"startTime"`
			Messages  []gemMsg `json:"messages"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			diag.AddCount("malformed-session-json", 1, "gemini session JSON skipped")
			return nil
		}
		externalID, startTime = doc.SessionID, doc.StartTime
		messages = doc.Messages
	} else {
		_ = sources.EachLineWithDiagnostics(fp, diag, func(m map[string]any) bool {
			switch sources.Str(m, "type") {
			case "session_metadata":
				if externalID == "" {
					externalID = sources.Str(m, "sessionId")
				}
				if startTime == "" {
					startTime = sources.NormalizeTS(m["startTime"])
				}
			case "message_update":
				if id := sources.Str(m, "id"); id != "" {
					if tok := sources.Sub(m, "tokens"); tok != nil {
						tokenUpdates[id] = tok
					}
				}
			default:
				if sources.Str(m, "type") != "" {
					var g gemMsg
					if raw, err := json.Marshal(m); err == nil {
						if json.Unmarshal(raw, &g) == nil {
							messages = append(messages, g)
						}
					}
				}
			}
			return true
		})
	}
	if externalID == "" {
		externalID = strings.TrimSuffix(filepath.Base(fp), filepath.Ext(fp))
	}

	sessionID := sources.SessionID(slug, externalID)
	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(externalID, 200),
		Attribution:       attr,
		Turns:             []contract.Turn{},
		Actions:           []contract.ActionEvent{},
	}
	var firstTS, lastTS string
	seq := 0
	prompts := sources.NewPromptScanner()
	for _, msg := range messages {
		ts := sources.NormalizeTS(msg.Timestamp)
		if ts != "" {
			if firstTS == "" {
				firstTS = ts
			}
			lastTS = ts
		}
		if msg.Type == "user" {
			prompts.ScanText(sources.ContentText(msg.Content))
			continue
		}
		if msg.Type != "gemini" {
			continue
		}
		tok := msg.Tokens
		if upd, ok := tokenUpdates[msg.ID]; ok {
			tok = upd // backfill wins
		}
		if tok == nil {
			continue
		}
		in, cached := sources.Num(tok, "input"), sources.Num(tok, "cached")
		out := sources.Num(tok, "output") + sources.Num(tok, "thoughts")
		if in >= cached {
			in -= cached
		}
		tid := redact.Cap(msg.ID, 200)
		if tid == "" {
			tid = "g:" + itoa(len(sess.Turns))
		}
		turn := contract.Turn{
			TurnID:          tid,
			TS:              ts,
			ModelProvider:   "google",
			ModelSlug:       msg.Model,
			InputTokens:     in,
			OutputTokens:    out,
			CacheReadTokens: cached,
		}
		calls := collectCalls(msg.Content)
		tc := len(calls)
		turn.ToolCallCount = &tc
		sess.Turns = append(sess.Turns, turn)
		for _, rc := range calls {
			if seq >= 5000 {
				break
			}
			kind, class, input, signals := sources.Classify(rc.name, rc.input)
			a := contract.ActionEvent{
				EventID:     sources.EventID(sessionID, tid, seq),
				SessionID:   sessionID,
				TurnID:      tid,
				Seq:         seq,
				TS:          ts,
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
	if len(sess.Turns) == 0 {
		return nil
	}
	sess.StartedAt = firstTS
	if sess.StartedAt == "" {
		sess.StartedAt = startTime
	}
	if sess.StartedAt == "" {
		sess.StartedAt = lastTS
	}
	if sess.StartedAt == "" {
		return nil
	}
	sess.EndedAt = lastTS
	sess.PromptSecrets = prompts.Hits()
	if len(sess.Turns) > 2000 {
		sess.Turns = sess.Turns[:2000]
	}
	return sess
}

type rawCall struct{ name, input string }

// collectCalls finds functionCall parts in gemini message content.
func collectCalls(content any) []rawCall {
	arr, ok := content.([]any)
	if !ok {
		return nil
	}
	var out []rawCall
	for _, item := range arr {
		block, ok := item.(map[string]any)
		if !ok {
			continue
		}
		fc := sources.Sub(block, "functionCall")
		if fc == nil {
			continue
		}
		name := sources.Str(fc, "name")
		if name == "" {
			continue
		}
		out = append(out, rawCall{name, sources.PrimaryInput(fc["args"])})
		if len(out) >= 40 {
			break
		}
	}
	return out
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
