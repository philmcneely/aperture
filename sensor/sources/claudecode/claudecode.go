// Package claudecode reads Claude Code per-project session JSONL
// (~/.claude/projects/<slug>/<session>.jsonl, plus subagent sidechains).
//
// Format notes that matter for correctness:
//   - Claude Code re-emits the same assistant API call as multiple JSONL
//     lines (streaming chunks; fresh uuid, SAME requestId, identical
//     usage). Turns are keyed by requestId so re-emissions collapse —
//     summing them inflates tokens ~2.5x.
//   - Tool-call content grows across chunks: keep the chunk with the
//     MOST calls per request, never a sum of sums.
//   - Bedrock-routed responses carry msg_bdrk_* message ids.
package claudecode

import (
	"strings"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "claude-code"

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("claude-code.projects") != "" }

type turnAgg struct {
	turn     contract.Turn
	calls    []rawCall
	provider string
}

type rawCall struct {
	name  string
	input string
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	dir := paths.Resolve("claude-code.projects")
	if dir == "" {
		return nil, nil
	}
	files := sources.WalkJSONL(dir, false, 2000)
	var out []contract.Session
	for _, fp := range files {
		if sources.FileMTimeMS(fp) < opts.SinceMillis {
			continue
		}
		sess := parseFile(fp, opts.Attribution, opts.Diagnostics)
		if sess != nil {
			out = append(out, *sess)
		}
	}
	return out, nil
}

func parseFile(fp string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	var externalID, startedAt, endedAt, gitBranch string
	turns := map[string]*turnAgg{}
	var turnOrder []string
	var actions []contract.ActionEvent
	seq := 0
	prompts := sources.NewPromptScanner()

	_ = sources.EachLineWithDiagnostics(fp, diag, func(m map[string]any) bool {
		if externalID == "" {
			externalID = sources.Str(m, "sessionId")
		}
		if gitBranch == "" {
			gitBranch = sources.Str(m, "gitBranch")
		}
		ts := sources.NormalizeTS(m["timestamp"])
		if ts != "" {
			if startedAt == "" {
				startedAt = ts
			}
			endedAt = ts
		}
		// Prompt-secret scan: in memory, redacted evidence only.
		if sources.Str(m, "type") == "user" {
			if msg := sources.Sub(m, "message"); msg != nil {
				prompts.ScanText(sources.ContentText(msg["content"]))
			}
			return true
		}
		if sources.Str(m, "type") != "assistant" {
			return true
		}
		msg := sources.Sub(m, "message")
		if msg == nil {
			return true
		}
		usage := sources.Sub(msg, "usage")
		if usage == nil {
			return true
		}
		// Dedup key: requestId collapses streaming re-emissions.
		key := sources.Str(m, "requestId")
		if key == "" {
			key = sources.Str(m, "uuid")
		}
		if key == "" || ts == "" {
			return true
		}
		provider := "anthropic"
		if strings.HasPrefix(sources.Str(msg, "id"), "msg_bdrk_") {
			provider = "anthropic-bedrock"
		}
		calls := collectCalls(msg["content"])
		agg, ok := turns[key]
		if !ok {
			agg = &turnAgg{}
			turns[key] = agg
			turnOrder = append(turnOrder, key)
		}
		agg.provider = provider
		agg.turn = contract.Turn{
			TurnID:           redact.Cap(key, 200),
			TS:               ts,
			ModelProvider:    provider,
			ModelSlug:        sources.Str(msg, "model"),
			InputTokens:      sources.Num(usage, "input_tokens"),
			OutputTokens:     sources.Num(usage, "output_tokens"),
			CacheReadTokens:  sources.Num(usage, "cache_read_input_tokens"),
			CacheWriteTokens: sources.Num(usage, "cache_creation_input_tokens"),
		}
		// Max semantics: the fullest chunk wins.
		if len(calls) > len(agg.calls) {
			agg.calls = calls
		}
		return true
	})

	if externalID == "" || startedAt == "" || len(turnOrder) == 0 {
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
		Turns:             []contract.Turn{},
		Actions:           []contract.ActionEvent{},
	}
	for _, key := range turnOrder {
		agg := turns[key]
		tc := len(agg.calls)
		agg.turn.ToolCallCount = &tc
		sess.Turns = append(sess.Turns, agg.turn)
		for _, rc := range agg.calls {
			if seq >= 5000 {
				break
			}
			kind, class, input, signals := sources.Classify(rc.name, rc.input)
			a := contract.ActionEvent{
				EventID:     sources.EventID(sessionID, agg.turn.TurnID, seq),
				SessionID:   sessionID,
				TurnID:      agg.turn.TurnID,
				Seq:         seq,
				TS:          agg.turn.TS,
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
			if kind == "read" || kind == "edit" || kind == "write" {
				a.TargetPath = sources.TargetPath(input)
			}
			actions = append(actions, a)
			seq++
		}
	}
	sess.Actions = actions
	sess.PromptSecrets = prompts.Hits()
	if len(sess.Turns) > 2000 {
		sess.Turns = sess.Turns[:2000]
	}
	return sess
}

// collectCalls extracts tool_use blocks from assistant message content.
func collectCalls(content any) []rawCall {
	arr, ok := content.([]any)
	if !ok {
		return nil
	}
	var out []rawCall
	for _, item := range arr {
		block, ok := item.(map[string]any)
		if !ok || sources.Str(block, "type") != "tool_use" {
			continue
		}
		name := sources.Str(block, "name")
		if name == "" {
			continue
		}
		out = append(out, rawCall{name: name, input: sources.PrimaryInput(block["input"])})
		if len(out) >= 40 {
			break
		}
	}
	return out
}
