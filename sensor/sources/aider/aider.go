// Package aider reads Aider's opt-in analytics log
// (~/.aider/analytics.jsonl, or AIDER_ANALYTICS_LOG / --analytics-log).
//
// Aider writes no local conversation repository by default: analytics are
// opt-in (--analytics-log or AIDER_ANALYTICS_LOG), chat/input history defaults
// are project-local files, and the LLM history option records raw prompt dumps
// only when explicitly configured. This adapter therefore reads the analytics
// JSONL event stream, which deliberately contains no prompt text, file
// contents, or shell command arguments.
//
// Events are grouped by Aider's actual process lifecycle: launched starts a
// session, cli session/gui session attach metadata, message_send events
// become zero-cache usage turns with the per-turn model/provider and
// prompt_tokens/completion_tokens counters, and exit closes the session.
// Empty launches are dropped. Logs without lifecycle markers (or message
// events outside a launch) retain the legacy hourly per-model bucket fallback
// so older analytics logs still parse. command_run events (shell execution
// via ! or /run) become call-only Bash actions with empty input because Aider
// does not record the command text, and no exit code or duration is invented.
// total_tokens, cost, total_cost, and other metadata are ignored (a record
// with only total_tokens is never split into invented prompt/completion
// counters); Aider reports no cache token counters, so cache buckets remain
// zero.
//
// Symlinked/non-regular analytics files are refused. Malformed JSONL lines,
// malformed events, symlink refusals, read errors, and parse limits emit
// content-free diagnostics. Aider remains forensic-only; no live hook adapter
// is claimed.
package aider

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "aider"

const (
	maxAnalyticsEvents   = 200000
	maxSessions          = 500
	maxTurnsPerSession   = 2000
	maxActionsPerSession = 5000
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, fp := range paths.ResolveAll("aider.analytics") {
		info, err := os.Lstat(fp)
		if err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			return true
		}
	}
	return false
}

type sessionBuilder struct {
	sessionID  string
	externalID string
	started    int64
	ended      int64
	model      string
	turns      []contract.Turn
	actions    []contract.ActionEvent
	seq        int
	turnLimit  bool
	actLimit   bool
}

type analyticsState struct {
	opts        sources.ScanOpts
	diag        *sources.Diagnostics
	filePath    string
	active      *sessionBuilder
	sessions    []*sessionBuilder
	buckets     map[string]*sessionBuilder
	bucketOrder []string
	launchIDs   map[string]int
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	fp := paths.Resolve("aider.analytics")
	if fp == "" {
		return nil, nil
	}
	info, err := os.Lstat(fp)
	if err != nil {
		opts.Diagnostics.AddCount("unreadable-file", 1, "Aider analytics log could not be inspected")
		return nil, nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		opts.Diagnostics.AddCount("unsafe-aider-artifact", 1, "symlinked or non-regular Aider analytics log refused")
		return nil, nil
	}
	if info.ModTime().UnixMilli() < opts.SinceMillis {
		return nil, nil
	}

	state := &analyticsState{
		opts: opts, diag: opts.Diagnostics, filePath: fp,
		buckets: map[string]*sessionBuilder{}, launchIDs: map[string]int{},
	}
	events := 0
	limitReported := false
	_ = sources.EachLineWithDiagnostics(fp, opts.Diagnostics, func(m map[string]any) bool {
		events++
		if events > maxAnalyticsEvents {
			if !limitReported {
				limitReported = true
				opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional Aider analytics events skipped")
			}
			return false
		}
		return state.processEvent(m)
	})
	state.finalizeActive()

	var out []contract.Session
	seen := map[string]bool{}
	appendSession := func(b *sessionBuilder) bool {
		if b == nil || (len(b.turns) == 0 && len(b.actions) == 0) {
			return true
		}
		if b.ended < b.started {
			b.ended = b.started
		}
		sess := contract.Session{
			SessionID:         sources.SessionID(slug, b.externalID),
			ExternalSessionID: redact.Cap(b.externalID, 200),
			Attribution:       opts.Attribution,
			StartedAt:         time.Unix(b.started, 0).UTC().Format(time.RFC3339),
			EndedAt:           time.Unix(b.ended, 0).UTC().Format(time.RFC3339),
			Turns:             b.turns,
			Actions:           b.actions,
		}
		if sess.Actions == nil {
			sess.Actions = []contract.ActionEvent{}
		}
		if beforeSince(&sess, opts.SinceMillis) {
			return true
		}
		if seen[sess.SessionID] {
			return true
		}
		if len(out) >= maxSessions {
			if !limitReported {
				limitReported = true
				opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional Aider sessions skipped")
			}
			return false
		}
		seen[sess.SessionID] = true
		out = append(out, sess)
		return true
	}
	for _, b := range state.sessions {
		if !appendSession(b) {
			return out, nil
		}
	}
	for _, key := range state.bucketOrder {
		if !appendSession(state.buckets[key]) {
			return out, nil
		}
	}
	return out, nil
}

func (s *analyticsState) processEvent(m map[string]any) bool {
	event := sources.Str(m, "event")
	t := eventUnixSeconds(m["time"])
	if event == "" || t <= 0 {
		s.diag.AddCount("malformed-aider-event", 1, "Aider analytics event skipped")
		return true
	}
	props := sources.Sub(m, "properties")
	userID := sources.Str(m, "user_id")
	switch event {
	case "launched":
		s.startSession(t, userID)
	case "cli session":
		if s.active == nil {
			s.startSession(t, userID)
		}
		if model := strings.TrimSpace(sources.Str(props, "main_model")); model != "" {
			s.active.model = model
		}
	case "gui session":
		if s.active == nil {
			s.startSession(t, userID)
		}
	case "message_send":
		if s.beforeSince(t) {
			return true
		}
		model := strings.TrimSpace(sources.Str(props, "main_model"))
		if s.active != nil {
			s.addSessionTurn(t, model, props)
		} else {
			s.addLegacyTurn(t, model, props)
		}
	case "command_run":
		if s.beforeSince(t) {
			return true
		}
		if s.active != nil {
			s.addCommandAction(t)
		}
	case "exit":
		if s.active != nil {
			if t > s.active.ended {
				s.active.ended = t
			}
			s.finalizeActive()
		}
	}
	return true
}

func (s *analyticsState) beforeSince(t int64) bool {
	if s.opts.SinceMillis <= 0 {
		return false
	}
	if t > math.MaxInt64/1000 {
		return false
	}
	return t*1000 < s.opts.SinceMillis
}

func (s *analyticsState) startSession(t int64, userID string) {
	s.finalizeActive()
	userHash := "anon"
	if trimmed := strings.TrimSpace(userID); trimmed != "" {
		sum := sha256.Sum256([]byte(trimmed))
		userHash = hex.EncodeToString(sum[:4])
	}
	externalID := "launch:" + userHash + ":" + strconv.FormatInt(t, 10)
	s.launchIDs[externalID]++
	if n := s.launchIDs[externalID]; n > 1 {
		// Distinguish same-second launches deterministically.
		externalID += ":" + strconv.Itoa(n)
	}
	s.active = &sessionBuilder{
		sessionID:  sources.SessionID(slug, externalID),
		externalID: externalID,
		started:    t,
		ended:      t,
	}
}

func (s *analyticsState) finalizeActive() {
	b := s.active
	if b == nil {
		return
	}
	s.active = nil
	if len(b.turns) == 0 && len(b.actions) == 0 {
		return
	}
	if b.ended < b.started {
		b.ended = b.started
	}
	if len(b.turns) == 0 {
		turn := contract.Turn{
			TurnID: "session_rollup",
			TS:     time.Unix(b.ended, 0).UTC().Format(time.RFC3339),
		}
		if b.model != "" {
			provider, modelSlug := splitModel(b.model)
			turn.ModelProvider = provider
			turn.ModelSlug = redact.Cap(redact.Text(modelSlug), 200)
		}
		if len(b.actions) > 0 {
			tc := len(b.actions)
			turn.ToolCallCount = &tc
		}
		b.turns = append(b.turns, turn)
	}
	s.sessions = append(s.sessions, b)
}

func (s *analyticsState) addSessionTurn(t int64, model string, props map[string]any) {
	b := s.active
	if model == "" {
		model = b.model
	}
	if len(b.turns) >= maxTurnsPerSession {
		if !b.turnLimit {
			b.turnLimit = true
			s.diag.AddCount("parse-limit-reached", 1, "additional Aider turns skipped")
		}
		return
	}
	provider, modelSlug := splitModel(model)
	turn := contract.Turn{
		TurnID:        redact.Cap(b.externalID+":"+strconv.Itoa(len(b.turns)), 200),
		TS:            time.Unix(t, 0).UTC().Format(time.RFC3339),
		ModelProvider: provider,
		ModelSlug:     redact.Cap(redact.Text(modelSlug), 200),
		InputTokens:   nonNegCount(props["prompt_tokens"]),
		OutputTokens:  nonNegCount(props["completion_tokens"]),
	}
	b.turns = append(b.turns, turn)
	if t > b.ended {
		b.ended = t
	}
}

func (s *analyticsState) addLegacyTurn(t int64, model string, props map[string]any) {
	hour := t - (t % 3600)
	key := model + "|" + strconv.FormatInt(hour, 10)
	b, ok := s.buckets[key]
	if !ok {
		b = &sessionBuilder{
			sessionID:  sources.SessionID(slug, key),
			externalID: key,
			started:    hour,
			ended:      hour,
			model:      model,
		}
		s.buckets[key] = b
		s.bucketOrder = append(s.bucketOrder, key)
	}
	if t > b.ended {
		b.ended = t
	}
	if len(b.turns) >= maxTurnsPerSession {
		if !b.turnLimit {
			b.turnLimit = true
			s.diag.AddCount("parse-limit-reached", 1, "additional Aider turns skipped")
		}
		return
	}
	provider, modelSlug := splitModel(model)
	b.turns = append(b.turns, contract.Turn{
		TurnID:        redact.Cap(key+":"+strconv.Itoa(len(b.turns)), 200),
		TS:            time.Unix(t, 0).UTC().Format(time.RFC3339),
		ModelProvider: provider,
		ModelSlug:     redact.Cap(redact.Text(modelSlug), 200),
		InputTokens:   nonNegCount(props["prompt_tokens"]),
		OutputTokens:  nonNegCount(props["completion_tokens"]),
	})
}

func (s *analyticsState) addCommandAction(t int64) {
	b := s.active
	if len(b.actions) >= maxActionsPerSession {
		if !b.actLimit {
			b.actLimit = true
			s.diag.AddCount("parse-limit-reached", 1, "additional Aider actions skipped")
		}
		return
	}
	callID := "aider:command_run:" + strconv.FormatInt(t, 10) + ":" + strconv.Itoa(b.seq)
	action := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "aider", b.seq),
		SessionID:  b.sessionID,
		Seq:        b.seq,
		TS:         time.Unix(t, 0).UTC().Format(time.RFC3339),
		ToolName:   "Bash",
		Kind:       "bash",
		ToolClass:  "write",
		EventType:  "command.exec",
		ToolCallID: redact.Cap(callID, 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(s.filePath, 1024)},
	}
	b.actions = append(b.actions, action)
	b.seq++
	if t > b.ended {
		b.ended = t
	}
}

func eventUnixSeconds(v any) int64 {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x <= 0 || x > math.MaxInt64 {
			return 0
		}
		return int64(x)
	case int64:
		if x <= 0 {
			return 0
		}
		return x
	case int:
		if x <= 0 {
			return 0
		}
		return int64(x)
	case json.Number:
		if f, err := x.Float64(); err == nil {
			return eventUnixSeconds(f)
		}
	case string:
		if n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

func nonNegCount(v any) int64 {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x <= 0 || x > math.MaxInt64 {
			return 0
		}
		return int64(x)
	case int64:
		if x < 0 {
			return 0
		}
		return x
	case int:
		if x < 0 {
			return 0
		}
		return int64(x)
	case json.Number:
		if f, err := x.Float64(); err == nil {
			return nonNegCount(f)
		}
	case string:
		if n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

func beforeSince(sess *contract.Session, sinceMillis int64) bool {
	if sinceMillis <= 0 {
		return false
	}
	ts := sess.EndedAt
	if ts == "" {
		ts = sess.StartedAt
	}
	tm, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return false
	}
	return tm.UnixMilli() < sinceMillis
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
	case strings.HasPrefix(m, "gpt"), strings.HasPrefix(m, "o1"), strings.HasPrefix(m, "o3"), strings.HasPrefix(m, "o4"):
		return "openai", model
	default:
		return "", model
	}
}

// itoa retained for compatibility with older tests/helpers.
func itoa(n int) string { return strconv.Itoa(n) }

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }
