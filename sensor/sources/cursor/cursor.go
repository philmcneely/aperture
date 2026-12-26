// Package cursor reads Cursor IDE composer conversations from state.vscdb
// (cursorDiskKV table: composerData:<uuid> conversation spines and
// bubbleId:<composer>:<bubble> message bodies).
//
// Safety notes: state.vscdb can reach tens of GB. Composer metadata is a
// keyed RANGE scan (never a rowid walk over every bubble blob), values are
// length-filtered in SQL, bubble rows are fetched by the composer's keyed
// prefix with length bounds, and pathological giant values are skipped.
// Read-only sqlitesafe snapshots are used; symlinks/non-regular databases are
// refused and store errors emit content-free diagnostics.
//
// Composer data supports current separate bubbleId rows plus legacy inline
// conversation arrays/maps. The composer's fullConversationHeadersOnly array
// is the authoritative message order; edited/abandoned bubbles not in headers
// are not attributed unless legacy inline data is the only source. Subagent
// composers (subagentInfo.parentComposerId) become child sessions with
// ParentSessionId/SubAgentId lineage and their prompts are never scanned.
//
// Message parsing:
//   - User bubbles (type 1) with plain text are genuine human prompts and are
//     scanned in memory for prompt secrets; attached files/context, richText
//     editor state, image blobs, and all non-text fields are never scanned or
//     emitted.
//   - Assistant response bubbles (type 2) emit zero-cache turns with per-turn
//     model/provider (bubble modelInfo.modelName or composer modelConfig) and
//     tokenCount inputTokens/outputTokens when recorded (Cursor's sparse zeros
//     remain zero; no cache counters are invented). Thinking-only and
//     tool-only bubbles do not emit model turns; sessions without any turns
//     emit a zero-token session_rollup with the tool-call count.
//   - toolFormerData tool calls become classified actions with native call IDs
//     and safe scalar inputs only (commands, paths, queries/patterns/URLs/names;
//     file contents, edit hunks/diffs, patches, prompts, and tool output are
//     never emitted). Terminal calls normalize to bash; completed/error/cancel
//     states pair call/result actions by call ID with structured exit codes
//     (exitCode/exitCodeV2), bash exit-code text fallback for completed
//     foreground commands (0), errors/rejections (1), no invented exit codes
//     for cancelled/timeout/background acknowledgements, and durations derived
//     only from explicit timingInfo start/end bounds.
//   - Titles, summaries, workspace URIs, thinking/reasoning, assistant text,
//     tool rawArgs/params/result payloads, and raw JSON blobs are never
//     prompt-scanned or emitted as prompts.
//
// Malformed composer/bubble JSON, oversized values, missing cursorDiskKV
// schema, symlink refusals, and parse limits emit content-free diagnostics.
package cursor

import (
	"database/sql"
	"encoding/json"
	"math"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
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
	maxBubbleValueBytes   = 8 * 1024 * 1024
	maxComposers          = 500
	maxBubblesPerSession  = 20000
	maxSessions           = 500
	maxTurns              = 2000
	maxActions            = 5000
	maxDurationMS         = 31_536_000_000
	maxExitCodeMatches    = 64
	maxExitCodeTextBytes  = 256 * 1024
)

var cursorExitCodeRe = regexp.MustCompile(`(?i)(?:exit code|exit status|exited with (?:exit )?(?:code|status)|command exited with (?:exit )?(?:code|status))\s*[:=]?\s*(-?\d+)`)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, dbPath := range paths.ResolveAll("cursor.globalStorage") {
		info, err := os.Lstat(dbPath)
		if err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			return true
		}
	}
	return false
}

type cursorHeader struct {
	BubbleID  string          `json:"bubbleId"`
	Type      int             `json:"type"`
	CreatedAt json.RawMessage `json:"createdAt"`
}

type cursorTimingInfo struct {
	ClientStartTime   float64 `json:"clientStartTime"`
	ClientRpcSendTime float64 `json:"clientRpcSendTime"`
	ClientSettleTime  float64 `json:"clientSettleTime"`
	ClientEndTime     float64 `json:"clientEndTime"`
}

type cursorTokenCount struct {
	InputTokens  int64 `json:"inputTokens"`
	OutputTokens int64 `json:"outputTokens"`
}

type cursorToolFormerData struct {
	Tool           int             `json:"tool"`
	ToolCallID     string          `json:"toolCallId"`
	ModelCallID    string          `json:"modelCallId"`
	Status         string          `json:"status"`
	Name           string          `json:"name"`
	RawArgs        json.RawMessage `json:"rawArgs"`
	Params         json.RawMessage `json:"params"`
	Result         json.RawMessage `json:"result"`
	Error          json.RawMessage `json:"error"`
	UserDecision   string          `json:"userDecision"`
	AdditionalData json.RawMessage `json:"additionalData"`
}

type cursorBubble struct {
	BubbleID       string                `json:"bubbleId"`
	Type           int                   `json:"type"`
	Text           string                `json:"text"`
	CreatedAt      json.RawMessage       `json:"createdAt"`
	CapabilityType int                   `json:"capabilityType"`
	ToolFormerData *cursorToolFormerData `json:"toolFormerData"`
	ModelInfo      struct {
		ModelName string `json:"modelName"`
	} `json:"modelInfo"`
	TokenCount cursorTokenCount  `json:"tokenCount"`
	TimingInfo *cursorTimingInfo `json:"timingInfo"`
}

type cursorSubagentInfo struct {
	ParentComposerID    string `json:"parentComposerId"`
	ParentComposerIDAlt string `json:"parentComposerID"`
}

type composerData struct {
	ComposerID    string `json:"composerId"`
	Name          string `json:"name"`
	CreatedAt     int64  `json:"createdAt"`
	LastUpdatedAt int64  `json:"lastUpdatedAt"`
	ModelConfig   struct {
		ModelName string `json:"modelName"`
	} `json:"modelConfig"`
	GitWorktree struct {
		BranchName string `json:"branchName"`
	} `json:"gitWorktree"`
	CreatedOnBranch             string              `json:"createdOnBranch"`
	SubagentInfo                *cursorSubagentInfo `json:"subagentInfo"`
	ParentComposerID            string              `json:"parentComposerId"`
	FullConversationHeadersOnly []cursorHeader      `json:"fullConversationHeadersOnly"`
	Conversation                json.RawMessage     `json:"conversation"`
	ConversationMap             json.RawMessage     `json:"conversationMap"`
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	var out []contract.Session
	seen := map[string]bool{}
	limitReported := false

	for _, dbPath := range paths.ResolveAll("cursor.globalStorage") {
		info, err := os.Lstat(dbPath)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Cursor global state database could not be inspected")
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			diag.AddCount("unsafe-cursor-artifact", 1, "symlinked or non-regular Cursor database refused")
			continue
		}
		sessions := scanDB(dbPath, opts, diag)
		for i := range sessions {
			sess := &sessions[i]
			if seen[sess.SessionID] {
				continue
			}
			if len(out) >= maxSessions {
				if !limitReported {
					limitReported = true
					diag.AddCount("parse-limit-reached", 1, "additional Cursor sessions skipped")
				}
				return out, nil
			}
			seen[sess.SessionID] = true
			out = append(out, *sess)
		}
	}
	return out, nil
}

type cursorBuilder struct {
	sessionID      string
	extID          string
	sourcePath     string
	subAgentID     string
	promptEligible bool
	prompts        *sources.PromptScanner
	diag           *sources.Diagnostics
	turns          []contract.Turn
	actions        []contract.ActionEvent
	seq            int
	toolCalls      int
	turnLimit      bool
	actionLimit    bool
}

func (b *cursorBuilder) sourceRef() *contract.SourceRef {
	if b.sourcePath == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *cursorBuilder) addTurn(id string, ts string, model string, input, output int64, toolCallCount int) string {
	turnID := redact.Cap(id, 200)
	if turnID == "" {
		turnID = "turn:" + strconv.Itoa(len(b.turns))
	}
	if len(b.turns) >= maxTurns {
		if !b.turnLimit {
			b.turnLimit = true
			b.diag.AddCount("parse-limit-reached", 1, "additional Cursor turns skipped")
		}
		return turnID
	}
	provider, modelSlug := providerAndSlug(model)
	if input < 0 {
		input = 0
	}
	if output < 0 {
		output = 0
	}
	turn := contract.Turn{
		TurnID:        turnID,
		TS:            ts,
		ModelProvider: provider,
		ModelSlug:     redact.Cap(redact.Text(modelSlug), 200),
		InputTokens:   input,
		OutputTokens:  output,
	}
	if toolCallCount > 0 {
		tc := toolCallCount
		turn.ToolCallCount = &tc
	}
	b.turns = append(b.turns, turn)
	return turnID
}

func (b *cursorBuilder) canEmitAction() bool {
	if len(b.actions) < maxActions {
		return true
	}
	if !b.actionLimit {
		b.actionLimit = true
		b.diag.AddCount("parse-limit-reached", 1, "additional Cursor actions skipped")
	}
	return false
}

func (b *cursorBuilder) addTool(tf *cursorToolFormerData, bubbleID, bubbleTS string, callMS, endMS int64, hasCall, hasEnd bool, turnID string) {
	toolName := strings.TrimSpace(tf.Name)
	if toolName == "" {
		return
	}
	rawVal := decodeFlexibleJSON(tf.RawArgs)
	paramsVal := decodeFlexibleJSON(tf.Params)
	rawMap := asMap(rawVal)
	paramsMap := asMap(paramsVal)
	input := cursorToolInput(toolName, rawMap, paramsMap)
	kind, class, redactedInput, signals := sources.Classify(toolName, input)
	safeToolName := redact.Cap(redact.Text(toolName), 200)
	callID := firstNonEmpty(tf.ToolCallID, tf.ModelCallID, bubbleID)
	if callID == "" {
		callID = "cursor:call:" + strconv.Itoa(b.seq)
	}
	capCallID := redact.Cap(redact.Text(callID), 200)
	b.toolCalls++

	callTS := bubbleTS
	call := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "cursor", b.seq),
		SessionID:   b.sessionID,
		TurnID:      turnID,
		Seq:         b.seq,
		TS:          callTS,
		ToolName:    safeToolName,
		Kind:        kind,
		ToolClass:   class,
		Input:       redactedInput,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
		ToolCallID:  capCallID,
		SubAgentID:  b.subAgentID,
		SourceType:  "artifact",
		Confidence:  "high",
		SourceRef:   b.sourceRef(),
	}
	if kind == "fetch" {
		call.TargetHost = sources.TargetHost(redactedInput)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		call.TargetPath = sources.TargetPath(redactedInput)
	}
	if !b.canEmitAction() {
		return
	}
	b.actions = append(b.actions, call)
	b.seq++

	status := strings.ToLower(strings.TrimSpace(tf.Status))
	resultVal := decodeFlexibleJSON(tf.Result)
	resultMap := asMap(resultVal)
	errorVal := decodeFlexibleJSON(tf.Error)
	errorPresent := hasContent(errorVal) || hasContent(resultMap["error"])
	rejected := boolFromAny(resultMap["rejected"]) ||
		strings.Contains(strings.ToLower(strings.TrimSpace(tf.UserDecision)), "reject") ||
		strings.Contains(strings.ToLower(strings.TrimSpace(tf.UserDecision)), "deny")
	background := boolFromAny(resultMap["background"]) ||
		boolFromAny(resultMap["run_in_background"]) ||
		boolFromAny(resultMap["runInBackground"]) ||
		boolFromAny(rawMap["background"]) || boolFromAny(rawMap["run_in_background"]) ||
		boolFromAny(paramsMap["background"]) || boolFromAny(paramsMap["run_in_background"])
	if status == "" {
		if tf.Result == nil && tf.Error == nil && tf.UserDecision == "" {
			return
		}
		status = "completed"
	}
	if status == "loading" || status == "running" || status == "pending" {
		return
	}

	outputText := resultText(resultVal, resultMap, errorVal)
	exit := cursorResultExit(resultMap, outputText, kind, status, rejected, errorPresent, background)
	resultTS := callTS
	if hasEnd && endMS > 0 {
		resultTS = msToRFC3339(endMS)
	}
	var duration *int64
	if hasCall && hasEnd && endMS > callMS && endMS-callMS > 0 && endMS-callMS <= maxDurationMS {
		v := endMS - callMS
		duration = &v
	}
	if !b.canEmitAction() {
		return
	}
	eventType := "tool.result"
	if kind == "bash" {
		eventType = "command.result"
	}
	result := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "cursor", b.seq),
		SessionID:  b.sessionID,
		TurnID:     turnID,
		Seq:        b.seq,
		TS:         resultTS,
		ToolName:   safeToolName,
		Kind:       kind,
		ToolClass:  class,
		EventType:  eventType,
		ToolCallID: capCallID,
		SubAgentID: b.subAgentID,
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  b.sourceRef(),
		ExitCode:   exit,
		DurationMS: duration,
	}
	b.actions = append(b.actions, result)
	b.seq++
}

func (b *cursorBuilder) processBubble(id string, typeHint int, bubble cursorBubble, fallbackTS string) {
	btype := typeHint
	if btype != 1 && btype != 2 {
		btype = bubble.Type
	}
	if btype == 0 {
		if bubble.ToolFormerData != nil || strings.TrimSpace(bubble.Text) != "" {
			btype = 2
		} else {
			return
		}
	}
	if btype == 1 {
		if !b.promptEligible {
			return
		}
		if bubble.CapabilityType == 15 || bubble.CapabilityType == 30 {
			return
		}
		if tf := bubble.ToolFormerData; tf != nil && strings.TrimSpace(tf.Name) != "" {
			return
		}
		if text := strings.TrimSpace(bubble.Text); text != "" {
			b.prompts.ScanText(bubble.Text)
		}
		return
	}

	bubbleTS := fallbackTS
	createdMS, hasCreated := parseCursorTimeRaw(bubble.CreatedAt)
	callMS, hasCall := createdMS, hasCreated
	if bubble.TimingInfo != nil {
		if ms := timingStartMS(bubble.TimingInfo); ms > 0 {
			callMS, hasCall = ms, true
		}
	}
	if hasCreated {
		bubbleTS = msToRFC3339(createdMS)
	} else if hasCall {
		bubbleTS = msToRFC3339(callMS)
	}
	var endMS int64
	hasEnd := false
	if bubble.TimingInfo != nil {
		if ms := timingEndMS(bubble.TimingInfo); ms > 0 {
			endMS, hasEnd = ms, true
		}
	}
	if !hasCall && hasEnd {
		callMS, hasCall = endMS, true
		bubbleTS = msToRFC3339(callMS)
	}

	toolName := ""
	if bubble.ToolFormerData != nil {
		toolName = strings.TrimSpace(bubble.ToolFormerData.Name)
	}
	isToolCall := toolName != ""
	isThinkingOnly := bubble.CapabilityType == 30 || (!isToolCall && strings.TrimSpace(bubble.Text) == "" && bubble.CapabilityType != 0 && bubble.CapabilityType != 15)

	model := strings.TrimSpace(bubble.ModelInfo.ModelName)
	hasUsage := bubble.TokenCount.InputTokens > 0 || bubble.TokenCount.OutputTokens > 0
	hasText := strings.TrimSpace(bubble.Text) != ""
	emitTurn := hasText || hasUsage
	// Thinking-only bubbles carry no answer/usage; tool-only bubbles are
	// represented by actions rather than model turns.
	if isThinkingOnly {
		emitTurn = false
	}
	turnID := ""
	if emitTurn {
		calls := 0
		if isToolCall {
			calls = 1
		}
		turnID = b.addTurn(id, bubbleTS, model, bubble.TokenCount.InputTokens, bubble.TokenCount.OutputTokens, calls)
	}
	if isToolCall {
		b.addTool(bubble.ToolFormerData, id, bubbleTS, callMS, endMS, hasCall, hasEnd, turnID)
	}
}

type bubbleRef struct {
	id         string
	typeHint   int
	fallbackTS string
	bubble     *cursorBubble
}

func scanDB(dbPath string, opts sources.ScanOpts, diag *sources.Diagnostics) []contract.Session {
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		diag.AddCount("unreadable-cursor-store", 1, "Cursor global state database could not be opened")
		return nil
	}
	defer cleanup()

	var tableName string
	if err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='cursorDiskKV'`).Scan(&tableName); err != nil {
		if err == sql.ErrNoRows {
			diag.AddCount("missing-cursor-schema", 1, "Cursor database has no cursorDiskKV table")
		} else {
			diag.AddCount("unreadable-cursor-store", 1, "Cursor database schema could not be read")
		}
		return nil
	}

	rows, err := db.Query(`
		SELECT rowid, key FROM cursorDiskKV
		WHERE key >= 'composerData:' AND key < 'composerData;'
		  AND length(value) <= ?
		ORDER BY rowid DESC LIMIT ?`, maxComposerValueBytes, maxComposers)
	if err != nil {
		diag.AddCount("unreadable-cursor-store", 1, "Cursor composer index could not be queried")
		return nil
	}
	defer rows.Close()

	var out []contract.Session
	malformedRows := 0
	malformedBubbles := 0
	for rows.Next() {
		var rowid int64
		var key string
		if err := rows.Scan(&rowid, &key); err != nil {
			malformedRows++
			continue
		}
		var rawValue any
		if err := db.QueryRow(`SELECT value FROM cursorDiskKV WHERE rowid = ?`, rowid).Scan(&rawValue); err != nil {
			malformedRows++
			continue
		}
		value := valueString(rawValue)
		if value == "" {
			malformedRows++
			continue
		}
		var cd composerData
		if err := json.Unmarshal([]byte(value), &cd); err != nil {
			malformedRows++
			continue
		}
		extID := strings.TrimSpace(cd.ComposerID)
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
		endedTS := msToRFC3339(updated)
		startedTS := msToRFC3339(created)

		parentID := ""
		if cd.SubagentInfo != nil {
			parentID = firstNonEmpty(cd.SubagentInfo.ParentComposerID, cd.SubagentInfo.ParentComposerIDAlt)
		}
		parentID = firstNonEmpty(parentID, cd.ParentComposerID)
		if parentID == extID {
			parentID = ""
		}
		parentSessionID := ""
		subAgentID := ""
		if parentID != "" {
			parentSessionID = sources.SessionID(slug, parentID)
			subAgentID = redact.Cap(extID, 200)
		}

		fallbackModel := strings.TrimSpace(cd.ModelConfig.ModelName)
		builder := &cursorBuilder{
			sessionID:      sources.SessionID(slug, extID),
			extID:          extID,
			sourcePath:     dbPath,
			subAgentID:     subAgentID,
			promptEligible: parentSessionID == "",
			prompts:        sources.NewPromptScanner(),
			diag:           diag,
		}

		inline := decodeInlineBubbles(cd.Conversation, cd.ConversationMap)
		bubbles := fetchBubbles(db, extID, diag, &malformedBubbles)

		var refs []bubbleRef
		if len(cd.FullConversationHeadersOnly) > maxBubblesPerSession {
			diag.AddCount("parse-limit-reached", 1, "additional Cursor bubbles skipped")
		}
		if len(cd.FullConversationHeadersOnly) > 0 {
			for i, h := range cd.FullConversationHeadersOnly {
				if i >= maxBubblesPerSession {
					break
				}
				id := strings.TrimSpace(h.BubbleID)
				if id == "" {
					id = "b:" + strconv.Itoa(i)
				}
				fallbackTS := endedTS
				if ms, ok := parseCursorTimeRaw(h.CreatedAt); ok {
					fallbackTS = msToRFC3339(ms)
				}
				var bubble *cursorBubble
				if b, ok := bubbles[id]; ok {
					bc := b
					bubble = &bc
				} else if b, ok := inline[id]; ok {
					bc := b
					bubble = &bc
				}
				refs = append(refs, bubbleRef{id: id, typeHint: h.Type, fallbackTS: fallbackTS, bubble: bubble})
			}
		} else if len(inline) > 0 {
			for _, id := range inlineOrder(cd.Conversation, cd.ConversationMap) {
				if len(refs) >= maxBubblesPerSession {
					diag.AddCount("parse-limit-reached", 1, "additional Cursor bubbles skipped")
					break
				}
				b, ok := inline[id]
				if !ok {
					continue
				}
				bc := b
				refs = append(refs, bubbleRef{id: id, typeHint: 0, fallbackTS: endedTS, bubble: &bc})
			}
		} else if len(bubbles) > 0 {
			ids := make([]string, 0, len(bubbles))
			for id := range bubbles {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				if len(refs) >= maxBubblesPerSession {
					diag.AddCount("parse-limit-reached", 1, "additional Cursor bubbles skipped")
					break
				}
				b := bubbles[id]
				bc := b
				refs = append(refs, bubbleRef{id: id, typeHint: 0, fallbackTS: endedTS, bubble: &bc})
			}
		}

		for _, ref := range refs {
			if ref.bubble == nil {
				if ref.typeHint == 2 {
					builder.addTurn(ref.id, ref.fallbackTS, fallbackModel, 0, 0, 0)
				}
				continue
			}
			// Fill model fallback before processing.
			if strings.TrimSpace(ref.bubble.ModelInfo.ModelName) == "" && fallbackModel != "" {
				ref.bubble.ModelInfo.ModelName = fallbackModel
			}
			builder.processBubble(ref.id, ref.typeHint, *ref.bubble, ref.fallbackTS)
		}

		if len(builder.turns) == 0 {
			provider, modelSlug := providerAndSlug(fallbackModel)
			turn := contract.Turn{
				TurnID:        "session_rollup",
				TS:            endedTS,
				ModelProvider: provider,
				ModelSlug:     redact.Cap(redact.Text(modelSlug), 200),
			}
			if builder.toolCalls > 0 {
				tc := builder.toolCalls
				turn.ToolCallCount = &tc
			}
			builder.turns = []contract.Turn{turn}
		}
		actions := builder.actions
		if actions == nil {
			actions = []contract.ActionEvent{}
		}
		branch := firstNonEmpty(cd.GitWorktree.BranchName, cd.CreatedOnBranch)
		out = append(out, contract.Session{
			SessionID:         builder.sessionID,
			ExternalSessionID: redact.Cap(extID, 200),
			Attribution:       opts.Attribution,
			StartedAt:         startedTS,
			EndedAt:           endedTS,
			GitBranch:         redact.Cap(branch, 250),
			ParentSessionID:   parentSessionID,
			SubAgentID:        subAgentID,
			Turns:             builder.turns,
			Actions:           actions,
			PromptSecrets:     builder.prompts.Hits(),
		})
	}
	diag.AddCount("malformed-cursor-row", malformedRows, "cursor composer rows skipped")
	diag.AddCount("malformed-cursor-bubble", malformedBubbles, "cursor bubble rows skipped")
	if err := rows.Err(); err != nil {
		diag.AddCount("unreadable-cursor-store", 1, "Cursor composer read ended early")
	}
	return out
}

func fetchBubbles(db *sql.DB, composerID string, diag *sources.Diagnostics, malformed *int) map[string]cursorBubble {
	out := map[string]cursorBubble{}
	if composerID == "" {
		return out
	}
	prefix := "bubbleId:" + composerID + ":"
	upper := "bubbleId:" + composerID + ";"
	rows, err := db.Query(`
		SELECT key, value FROM cursorDiskKV
		WHERE key >= ? AND key < ? AND length(value) <= ?
		ORDER BY key LIMIT ?`, prefix, upper, maxBubbleValueBytes, maxBubblesPerSession+1)
	if err != nil {
		diag.AddCount("unreadable-cursor-store", 1, "Cursor bubble index could not be queried")
		return out
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		count++
		if count > maxBubblesPerSession {
			diag.AddCount("parse-limit-reached", 1, "additional Cursor bubble rows skipped")
			break
		}
		var key string
		var rawValue any
		if err := rows.Scan(&key, &rawValue); err != nil {
			*malformed = *malformed + 1
			continue
		}
		value := valueString(rawValue)
		if value == "" {
			*malformed = *malformed + 1
			continue
		}
		var bubble cursorBubble
		if err := json.Unmarshal([]byte(value), &bubble); err != nil {
			*malformed = *malformed + 1
			continue
		}
		id := strings.TrimSpace(bubble.BubbleID)
		if id == "" {
			if idx := strings.LastIndex(key, ":"); idx >= 0 {
				id = strings.TrimSpace(key[idx+1:])
			}
		}
		if id == "" {
			*malformed = *malformed + 1
			continue
		}
		out[id] = bubble
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("unreadable-cursor-store", 1, "Cursor bubble read ended early")
	}
	return out
}

func decodeInlineBubbles(conversationRaw, mapRaw json.RawMessage) map[string]cursorBubble {
	out := map[string]cursorBubble{}
	put := func(key string, b cursorBubble) {
		id := strings.TrimSpace(b.BubbleID)
		if id == "" {
			id = strings.TrimSpace(key)
		}
		if id == "" {
			return
		}
		if _, exists := out[id]; !exists {
			out[id] = b
		}
	}
	if len(strings.TrimSpace(string(conversationRaw))) > 0 {
		var list []cursorBubble
		if json.Unmarshal(conversationRaw, &list) == nil {
			for i, b := range list {
				put("inline:"+strconv.Itoa(i), b)
			}
		}
	}
	if len(strings.TrimSpace(string(mapRaw))) > 0 {
		var m map[string]cursorBubble
		if json.Unmarshal(mapRaw, &m) == nil {
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				put(k, m[k])
			}
		}
	}
	return out
}

func inlineOrder(conversationRaw, mapRaw json.RawMessage) []string {
	order := []string{}
	seen := map[string]bool{}
	add := func(id string) {
		if id != "" && !seen[id] {
			seen[id] = true
			order = append(order, id)
		}
	}
	if len(strings.TrimSpace(string(conversationRaw))) > 0 {
		var list []cursorBubble
		if json.Unmarshal(conversationRaw, &list) == nil {
			for i, b := range list {
				id := strings.TrimSpace(b.BubbleID)
				if id == "" {
					id = "inline:" + strconv.Itoa(i)
				}
				add(id)
			}
		}
	}
	if len(strings.TrimSpace(string(mapRaw))) > 0 {
		var m map[string]cursorBubble
		if json.Unmarshal(mapRaw, &m) == nil {
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				b := m[k]
				id := strings.TrimSpace(b.BubbleID)
				if id == "" {
					id = strings.TrimSpace(k)
				}
				add(id)
			}
		}
	}
	return order
}

// ── tool input, result, and time helpers ────────────────────────────

var cursorSafeToolKeys = []string{
	"command", "cmd", "script", "target_file", "targetFile", "path", "file_path",
	"filePath", "relativeWorkspacePath", "effectiveUri", "url", "uri", "query",
	"pattern", "regex", "glob", "name", "description", "mode", "server", "tool",
	"tool_name", "language", "directory", "dir_path", "search_term",
}

func cursorToolInput(toolName string, raw, params map[string]any) string {
	if len(raw) == 0 && len(params) == 0 {
		return ""
	}
	get := func(keys ...string) string {
		for _, m := range []map[string]any{raw, params} {
			for _, key := range keys {
				if s := scalarString(m[key]); s != "" {
					return s
				}
			}
		}
		return ""
	}
	l := strings.ToLower(strings.TrimSpace(toolName))
	switch {
	case strings.Contains(l, "terminal") || strings.Contains(l, "shell") ||
		strings.Contains(l, "bash") || strings.Contains(l, "command") || strings.Contains(l, "exec"):
		return get("command", "cmd", "script", "commandLine", "command_line")
	case strings.Contains(l, "read") || strings.Contains(l, "edit") ||
		strings.Contains(l, "write") || strings.Contains(l, "replace") ||
		strings.Contains(l, "patch") || strings.Contains(l, "delete") || l == "create":
		return get("target_file", "path", "targetFile", "relativeWorkspacePath", "effectiveUri", "file_path", "filePath")
	case strings.Contains(l, "search") || strings.Contains(l, "grep") ||
		strings.Contains(l, "glob") || strings.Contains(l, "find") ||
		strings.Contains(l, "list_dir") || strings.Contains(l, "read_lints"):
		return get("pattern", "regex", "query", "glob", "search_term", "target_file", "path", "directory", "dir_path", "relativeWorkspacePath")
	case strings.Contains(l, "web") || strings.Contains(l, "fetch") || strings.Contains(l, "http"):
		return get("query", "search_term", "url", "uri")
	}
	for _, key := range cursorSafeToolKeys {
		if s := scalarString(raw[key]); s != "" {
			return s
		}
		if s := scalarString(params[key]); s != "" {
			return s
		}
	}
	return ""
}

func cursorResultExit(resultMap map[string]any, output, kind, status string, rejected, errorPresent, background bool) *int {
	if resultMap != nil && !background {
		for _, key := range []string{"exitCodeV2", "exitCode", "exit_code", "exit_code_v2", "returnCode", "returncode"} {
			if n, ok := intFromAny(resultMap[key]); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
				v := int(n)
				return &v
			}
		}
	}
	if background {
		return nil
	}
	switch status {
	case "cancelled", "canceled", "loading", "running", "pending", "timeout", "timed_out", "timedout", "interrupted", "signal":
		return nil
	case "error", "failed", "failure":
		if kind == "bash" {
			if code, ok := lastExitCode(output); ok {
				return &code
			}
		}
		v := 1
		return &v
	case "completed", "complete", "success", "":
		if rejected || errorPresent {
			if kind == "bash" {
				if code, ok := lastExitCode(output); ok {
					return &code
				}
			}
			v := 1
			return &v
		}
		if kind == "bash" {
			if code, ok := lastExitCode(output); ok {
				return &code
			}
			if noExitAcknowledgement(strings.ToLower(output)) {
				return nil
			}
			v := 0
			return &v
		}
		return nil
	default:
		if rejected || errorPresent {
			v := 1
			return &v
		}
		return nil
	}
}

func resultText(resultVal any, resultMap map[string]any, errorVal any) string {
	var out string
	if s, ok := resultVal.(string); ok {
		out = s
	}
	if resultMap != nil {
		for _, key := range []string{"output", "stdout", "stderr", "error", "message"} {
			if s := scalarString(resultMap[key]); s != "" {
				out += "\n" + s
			}
		}
	}
	if s := scalarString(errorVal); s != "" {
		out += "\n" + s
	}
	if len(out) > maxExitCodeTextBytes {
		out = out[:maxExitCodeTextBytes]
	}
	return out
}

func lastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := cursorExitCodeRe.FindAllStringSubmatch(text, maxExitCodeMatches)
	if len(matches) == 0 {
		return 0, false
	}
	last := matches[len(matches)-1]
	if len(last) != 2 {
		return 0, false
	}
	code, err := strconv.Atoi(strings.TrimSpace(last[1]))
	if err != nil || code < math.MinInt32 || code > math.MaxInt32 {
		return 0, false
	}
	return code, true
}

func noExitAcknowledgement(lower string) bool {
	for _, marker := range []string{
		"command running in background", "running in background", "moved to background",
		"timed out", "command timed out", "terminated by signal",
		"process terminated by signal", "command was interrupted", "interrupted",
		"canceled", "cancelled", "killed", "exit code: <undefined",
		"exit code is undefined", "exit status: unknown",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func timingStartMS(t *cursorTimingInfo) int64 {
	if t == nil {
		return 0
	}
	for _, f := range []float64{t.ClientStartTime, t.ClientRpcSendTime} {
		if ms := floatMS(f); ms > 0 {
			return ms
		}
	}
	return 0
}

func timingEndMS(t *cursorTimingInfo) int64 {
	if t == nil {
		return 0
	}
	for _, f := range []float64{t.ClientEndTime, t.ClientSettleTime} {
		if ms := floatMS(f); ms > 0 {
			return ms
		}
	}
	return 0
}

func floatMS(f float64) int64 {
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return 0
	}
	return int64(math.Round(f))
}

func parseCursorTimeRaw(raw json.RawMessage) (int64, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return 0, false
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return 0, false
	}
	return parseCursorTimeAny(v)
}

func parseCursorTimeAny(v any) (int64, bool) {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, false
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return parseCursorEpoch(f)
		}
		if tm, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return tm.UnixMilli(), true
		}
		return 0, false
	case float64:
		return parseCursorEpoch(x)
	case int64:
		return parseCursorEpoch(float64(x))
	case int:
		return parseCursorEpoch(float64(x))
	case json.Number:
		if f, err := x.Float64(); err == nil {
			return parseCursorEpoch(f)
		}
	}
	return 0, false
}

func parseCursorEpoch(f float64) (int64, bool) {
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return 0, false
	}
	if f < 1e12 {
		f *= 1000
	}
	return int64(math.Round(f)), true
}

func decodeFlexibleJSON(raw json.RawMessage) any {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil
	}
	if s, ok := v.(string); ok {
		ts := strings.TrimSpace(s)
		if ts == "" {
			return nil
		}
		var inner any
		if json.Unmarshal([]byte(ts), &inner) == nil {
			return inner
		}
		return s
	}
	return v
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func hasContent(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(x) != ""
	case map[string]any:
		return len(x) > 0
	case []any:
		return len(x) > 0
	case bool:
		return x
	}
	return true
}

func scalarString(v any) string {
	switch s := v.(type) {
	case string:
		return strings.TrimSpace(s)
	case []any:
		var parts []string
		for _, item := range s {
			if str, ok := item.(string); ok && strings.TrimSpace(str) != "" {
				parts = append(parts, strings.TrimSpace(str))
			} else {
				return ""
			}
		}
		return strings.Join(parts, " ")
	case float64:
		if math.IsNaN(s) || math.IsInf(s, 0) || s != math.Trunc(s) {
			return ""
		}
		return strconv.FormatInt(int64(s), 10)
	case int:
		return strconv.Itoa(s)
	case int64:
		return strconv.FormatInt(s, 10)
	case json.Number:
		return strings.TrimSpace(string(s))
	}
	return ""
}

func intFromAny(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x != math.Trunc(x) || x < math.MinInt64 || x > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	case int:
		return int64(x), true
	case int64:
		return x, true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, false
		}
		n, err := strconv.ParseInt(s, 10, 64)
		return n, err == nil
	}
	return 0, false
}

func boolFromAny(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case int:
		return x != 0
	case int64:
		return x != 0
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "true", "1", "yes":
			return true
		}
	}
	return false
}

func valueString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	}
	return ""
}

func providerAndSlug(model string) (provider, modelSlug string) {
	model = strings.TrimSpace(model)
	if model == "" {
		return "cursor", ""
	}
	if i := strings.Index(model, "/"); i > 0 {
		return model[:i], model[i+1:]
	}
	l := strings.ToLower(model)
	switch {
	case strings.Contains(l, "claude"):
		return "anthropic", model
	case strings.HasPrefix(l, "gpt"), strings.HasPrefix(l, "o1"), strings.HasPrefix(l, "o3"), strings.HasPrefix(l, "o4"):
		return "openai", model
	case strings.Contains(l, "gemini"):
		return "google", model
	default:
		return "cursor", model
	}
}

func msToRFC3339(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
