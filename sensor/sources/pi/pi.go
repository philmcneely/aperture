// Package pi reads Pi coding-agent session transcripts stored as JSONL under
// ~/.pi/agent/sessions/<encoded-cwd>/<timestamp>_<session-id>.jsonl.
//
// Each file begins with a session header followed by tree entries. Message
// entries carry user text (prompt-secret scanned), assistant content with
// toolCall blocks and provider token usage, toolResult blocks (never scanned
// as prompts), and direct bashExecution records.
package pi

import (
	"fmt"
	"strings"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "pi"

const (
	maxTurns   = 2000
	maxActions = 5000
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("pi.sessions") != "" }

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	for _, root := range paths.ResolveAll("pi.sessions") {
		for _, fp := range sources.WalkJSONL(root, false, 1000) {
			if sources.FileMTimeMS(fp) < opts.SinceMillis {
				continue
			}
			if sess := parseFile(fp, opts.Attribution, opts.Diagnostics); sess != nil {
				out = append(out, *sess)
			}
		}
	}
	return out, nil
}

// ParseSessionFile parses one Pi-format session JSONL file using toolSlug for
// derived session identifiers. Hosts embedding the Pi session format (for
// example Auggie 1.x) can reuse this parser without duplicating its logic.
func ParseSessionFile(fp, toolSlug string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	if strings.TrimSpace(toolSlug) == "" {
		toolSlug = slug
	}
	return parseFileForSlug(fp, toolSlug, attr, diag)
}

func parseFile(fp string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	return parseFileForSlug(fp, slug, attr, diag)
}

func parseFileForSlug(fp, toolSlug string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	var header map[string]any
	var headerTS string
	var firstTS, lastTS string
	var modelProvider, modelSlug string
	var turns []contract.Turn
	var actions []contract.ActionEvent
	var seq int
	sawMessage := false
	prompts := sources.NewPromptScanner()
	sessionID := ""

	_ = sources.EachLineWithDiagnostics(fp, diag, func(m map[string]any) bool {
		typ := sources.Str(m, "type")
		if typ == "session" {
			if header == nil {
				header = m
				headerTS = sources.NormalizeTS(m["timestamp"])
				if headerTS != "" {
					if firstTS == "" {
						firstTS = headerTS
					}
					lastTS = headerTS
				}
				if id := strings.TrimSpace(sources.Str(m, "id")); id != "" {
					sessionID = sources.SessionID(toolSlug, id)
				}
			}
			return true
		}
		if header == nil || sessionID == "" {
			return true
		}
		ts := entryTS(m)
		if ts != "" {
			if firstTS == "" {
				firstTS = ts
			}
			lastTS = ts
		}
		eventTS := ts
		if eventTS == "" {
			eventTS = lastTS
		}
		if eventTS == "" {
			eventTS = firstTS
		}

		switch typ {
		case "model_change":
			if p := sources.Str(m, "provider"); p != "" {
				modelProvider = p
			}
			if id := sources.Str(m, "modelId"); id != "" {
				modelSlug = id
			}
		case "message":
			msg := sources.Sub(m, "message")
			if msg == nil {
				return true
			}
			sawMessage = true
			role := sources.Str(msg, "role")
			entryID := redact.Cap(sources.Str(m, "id"), 200)
			switch role {
			case "user":
				// Only human/typed user message content is scanned; assistant,
				// thinking, toolResult, and tool output blocks are excluded.
				prompts.ScanText(sources.ContentText(msg["content"]))
			case "assistant":
				if p := sources.Str(msg, "provider"); p != "" {
					modelProvider = p
				}
				model := sources.Str(msg, "responseModel")
				if model == "" {
					model = sources.Str(msg, "model")
				}
				if model != "" {
					modelSlug = model
				}
				if usage := sources.Sub(msg, "usage"); usage != nil {
					turns = appendPiTurn(turns, contract.Turn{
						TurnID:           piTurnID(entryID, len(turns)),
						TS:               firstNonEmpty(ts, eventTS, firstTS),
						ModelProvider:    redact.Cap(modelProvider, 200),
						ModelSlug:        redact.Cap(modelSlug, 200),
						InputTokens:      sources.Num(usage, "input"),
						OutputTokens:     sources.Num(usage, "output"),
						CacheReadTokens:  sources.Num(usage, "cacheRead"),
						CacheWriteTokens: sources.Num(usage, "cacheWrite"),
					})
				}
				if blocks, ok := msg["content"].([]any); ok {
					for _, item := range blocks {
						block, ok := item.(map[string]any)
						if !ok || sources.Str(block, "type") != "toolCall" || len(actions) >= maxActions {
							continue
						}
						name := sources.Str(block, "name")
						if name == "" {
							continue
						}
						rawInput := sources.PrimaryInput(block["arguments"])
						kind, class, input, signals := sources.Classify(name, rawInput)
						a := contract.ActionEvent{
							EventID:     sources.EventID(sessionID, "messages", seq),
							SessionID:   sessionID,
							Seq:         seq,
							TS:          firstNonEmpty(ts, eventTS, firstTS),
							ToolName:    redact.Cap(name, 200),
							Kind:        kind,
							ToolClass:   class,
							Input:       input,
							RiskSignals: signals,
							EventType:   contract.DefaultEventType(kind),
						}
						if id := sources.Str(block, "id"); id != "" {
							a.ToolCallID = redact.Cap(id, 200)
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
				}
			case "toolResult":
				// Tool and summary usage contributes to session totals, but
				// tool output content is never prompt-scanned.
				if usage := sources.Sub(msg, "usage"); usage != nil {
					provider := modelProvider
					if p := sources.Str(msg, "provider"); p != "" {
						provider = p
					}
					model := modelSlug
					if m := sources.Str(msg, "model"); m != "" {
						model = m
					}
					turns = appendPiTurn(turns, contract.Turn{
						TurnID:           piTurnID(entryID, len(turns)),
						TS:               firstNonEmpty(ts, eventTS, firstTS),
						ModelProvider:    redact.Cap(provider, 200),
						ModelSlug:        redact.Cap(model, 200),
						InputTokens:      sources.Num(usage, "input"),
						OutputTokens:     sources.Num(usage, "output"),
						CacheReadTokens:  sources.Num(usage, "cacheRead"),
						CacheWriteTokens: sources.Num(usage, "cacheWrite"),
					})
				}
			case "bashExecution":
				if len(actions) >= maxActions {
					break
				}
				command := sources.Str(msg, "command")
				if command == "" {
					break
				}
				kind, class, input, signals := sources.Classify("bash", command)
				a := contract.ActionEvent{
					EventID:     sources.EventID(sessionID, "messages", seq),
					SessionID:   sessionID,
					Seq:         seq,
					TS:          firstNonEmpty(ts, eventTS, firstTS),
					ToolName:    "bash",
					Kind:        kind,
					ToolClass:   class,
					Input:       input,
					RiskSignals: signals,
					EventType:   contract.DefaultEventType(kind),
				}
				if entryID != "" {
					a.ToolCallID = entryID
				}
				actions = append(actions, a)
				seq++
			}
		}
		return true
	})

	if header == nil || sessionID == "" {
		diag.AddCount("malformed-session-header", 1, toolSlug+" session header missing or invalid")
		return nil
	}
	if !sawMessage {
		return nil
	}
	startedTS := headerTS
	if startedTS == "" {
		startedTS = firstTS
	}
	if startedTS == "" {
		return nil
	}
	endedTS := lastTS
	if endedTS == "" {
		endedTS = startedTS
	}
	if len(turns) == 0 {
		// Preserve sessions with actions/prompts but no provider usage.
		turns = append(turns, contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedTS,
			ModelProvider: redact.Cap(modelProvider, 200),
			ModelSlug:     redact.Cap(modelSlug, 200),
		})
	}
	externalID := strings.TrimSpace(sources.Str(header, "id"))
	sess := contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(externalID, 200),
		Attribution:       attr,
		StartedAt:         startedTS,
		EndedAt:           endedTS,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     prompts.Hits(),
	}
	if parent := parentExternalID(sources.Str(header, "parentSession")); parent != "" {
		sess.ParentSessionID = sources.SessionID(toolSlug, parent)
	}
	return &sess
}

func entryTS(m map[string]any) string {
	if ts := sources.NormalizeTS(m["timestamp"]); ts != "" {
		return ts
	}
	if msg := sources.Sub(m, "message"); msg != nil {
		return sources.NormalizeTS(msg["timestamp"])
	}
	return ""
}

func piTurnID(entryID string, n int) string {
	if entryID != "" {
		return entryID
	}
	return fmt.Sprintf("turn_%d", n)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func parentExternalID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	raw = strings.TrimSuffix(raw, ".zst")
	base := raw
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	base = strings.TrimSuffix(base, ".jsonl")
	if i := strings.LastIndex(base, "_"); i >= 0 && i+1 < len(base) {
		return base[i+1:]
	}
	return base
}

func appendPiTurn(turns []contract.Turn, t contract.Turn) []contract.Turn {
	if len(turns) >= maxTurns {
		last := &turns[len(turns)-1]
		last.InputTokens += t.InputTokens
		last.OutputTokens += t.OutputTokens
		last.CacheReadTokens += t.CacheReadTokens
		last.CacheWriteTokens += t.CacheWriteTokens
		return turns
	}
	return append(turns, t)
}
