// Package omp reads oh-my-pi (omp) session transcripts. omp inherits the
// shared session JSONL format: a session header followed by typed tree entries
// (message user/assistant/toolResult/developer, model_change, toolCall blocks,
// per-message usage, bashExecution). This adapter reuses the shared parser with
// the omp slug and discovers the default profile, named profiles, and optional
// XDG store locations. Discovery/files are bounded and symlinked/non-regular
// artifacts are refused with content-free diagnostics. Prompt-secret scanning
// is re-validated in the wrapper so only visible human root-session text is
// scanned (hidden/visibility/synthetic/auto flags, reminders/XML wrappers,
// hooks, subagent sessions, assistant/reasoning, and tool output excluded).
// Tool outcomes, safe scalar inputs, lineage, and fractional timestamps are
// normalized without emitting prompt or tool-output bodies.
package omp

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sources/pi"
)

const slug = "omp"

const (
	maxFiles           = 1000
	maxSessions        = 2000
	maxEntries         = 20_000
	maxWalkDepth       = 6
	maxTranscriptBytes = 64 * 1024 * 1024
	maxDurationMS      = 31_536_000_000
	maxResultText      = 256 * 1024
)

var (
	ompExitCodeRe     = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Command exited with status|Exit code|Exit status|exited with (?:exit )?(?:code|status)|failed with (?:exit )?code|exit code is)\s*[:=]?\s*(-?\d+)`)
	ompReminderBlocks = []string{
		"system-reminder", "system_reminder", "system-notification", "system_notification",
		"system-alert", "system_alert", "local-command", "local-command-stdout", "local-command-stderr",
		"command-name", "command-message", "command-args", "environment_context",
		"environment_details", "environment-details", "user_info", "rules", "git_status",
		"attached_files", "memory", "context", "summary", "conversation_summary",
		"agent_skills", "custom_subagents", "mcp", "repository_info", "project_layout",
		"files", "folders", "external_links", "skill", "skills", "timestamp",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	return len(ompScanRoots(nil)) > 0
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	var out []contract.Session
	seen := map[string]bool{}
	for _, root := range ompScanRoots(diag) {
		if len(out) >= maxSessions {
			diag.AddCount("parse-limit-reached", 1, "additional omp sessions skipped")
			break
		}
		for _, fp := range walkOmpSessionFiles(root, diag) {
			info, err := os.Lstat(fp)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "omp session artifact could not be inspected")
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				diag.AddCount("unsafe-omp-artifact", 1, "symlinked or non-regular omp session transcript refused")
				continue
			}
			if info.Size() > maxTranscriptBytes && !strings.HasSuffix(strings.ToLower(fp), ".zst") &&
				!strings.HasSuffix(strings.ToLower(fp), ".zstd") {
				diag.AddCount("parse-limit-reached", 1, "omp session transcript exceeds size limit")
				continue
			}
			if opts.SinceMillis > 0 && info.ModTime().UnixMilli() < opts.SinceMillis {
				continue
			}
			sess := pi.ParseSessionFile(fp, slug, opts.Attribution, diag)
			if sess == nil {
				continue
			}
			postProcessOmpSession(sess, fp, info)
			if beforeSince(sess, opts.SinceMillis) {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(sess.ExternalSessionID))
			if key != "" && seen[key] {
				continue
			}
			if len(out) >= maxSessions {
				diag.AddCount("parse-limit-reached", 1, "additional omp sessions skipped")
				break
			}
			if key != "" {
				seen[key] = true
			}
			out = append(out, *sess)
		}
	}
	return out, nil
}

func ompScanRoots(diag *sources.Diagnostics) []string {
	var out []string
	seenCandidate := map[string]bool{}
	seenRoot := map[string]bool{}
	addRoot := func(path string) {
		path = filepath.Clean(strings.TrimSpace(path))
		if path == "" || path == "." || seenCandidate[path] {
			return
		}
		seenCandidate[path] = true
		info, err := os.Lstat(path)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-directory", 1, "omp sessions directory could not be inspected")
			}
			return
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-omp-artifact", 1, "symlinked or non-regular omp sessions root refused")
			return
		}
		if seenRoot[path] {
			return
		}
		seenRoot[path] = true
		out = append(out, path)
	}
	home, homeErr := os.UserHomeDir()
	if configured := strings.TrimSpace(os.Getenv("PI_CODING_AGENT_DIR")); configured != "" {
		addRoot(filepath.Join(configured, "sessions"))
	} else if homeErr == nil && home != "" {
		addRoot(filepath.Join(home, ".omp", "agent", "sessions"))
	}
	xdgData := strings.TrimSpace(os.Getenv("XDG_DATA_HOME"))
	if xdgData == "" && homeErr == nil && home != "" {
		xdgData = filepath.Join(home, ".local", "share")
	}
	if xdgData != "" {
		addRoot(filepath.Join(xdgData, "omp", "sessions"))
	}
	for _, root := range paths.ResolveAll("omp.sessions") {
		addRoot(root)
	}
	if homeErr != nil || home == "" {
		return out
	}
	addProfileSessions := func(profilesRoot, suffix string) {
		profilesRoot = filepath.Clean(strings.TrimSpace(profilesRoot))
		if profilesRoot == "" || profilesRoot == "." {
			return
		}
		info, err := os.Lstat(profilesRoot)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-directory", 1, "omp profiles directory could not be inspected")
			}
			return
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-omp-artifact", 1, "symlinked or non-regular omp profiles directory refused")
			return
		}
		entries, err := os.ReadDir(profilesRoot)
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "omp profiles directory could not be read")
			return
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".") {
				continue
			}
			profileDir := filepath.Join(profilesRoot, entry.Name())
			pinfo, err := os.Lstat(profileDir)
			if err != nil {
				diag.AddCount("unreadable-directory", 1, "omp profile directory could not be inspected")
				continue
			}
			if pinfo.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-omp-artifact", 1, "symlinked omp profile directory refused")
				continue
			}
			if !pinfo.IsDir() {
				continue
			}
			addRoot(filepath.Join(profileDir, suffix))
		}
	}
	// Named profiles under ~/.omp/profiles/<name>/agent/sessions.
	if configured := strings.TrimSpace(os.Getenv("PI_CODING_AGENT_DIR")); configured == "" {
		addProfileSessions(filepath.Join(home, ".omp", "profiles"), filepath.Join("agent", "sessions"))
	}
	xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME"))
	if xdg == "" {
		xdg = filepath.Join(home, ".local", "share")
	}
	addProfileSessions(filepath.Join(xdg, "omp", "profiles"), "sessions")
	return out
}

func isOmpSessionFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".jsonl") || strings.HasSuffix(lower, ".jsonl.zst") ||
		strings.HasSuffix(lower, ".jsonl.zstd")
}

func walkOmpSessionFiles(root string, diag *sources.Diagnostics) []string {
	var out []string
	limitReported := false
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > maxWalkDepth || limitReported {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "omp sessions directory could not be read")
			return
		}
		for _, entry := range entries {
			if limitReported {
				return
			}
			name := entry.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			fp := filepath.Join(dir, name)
			info, err := os.Lstat(fp)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "omp session artifact could not be inspected")
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-omp-artifact", 1, "symlinked omp session artifact refused")
				continue
			}
			if info.IsDir() {
				if isOmpSessionFile(name) {
					diag.AddCount("unsafe-omp-artifact", 1, "non-regular omp session artifact refused")
					continue
				}
				walk(fp, depth+1)
				continue
			}
			if !isOmpSessionFile(name) {
				continue
			}
			if !info.Mode().IsRegular() {
				diag.AddCount("unsafe-omp-artifact", 1, "non-regular omp session artifact refused")
				continue
			}
			if len(out) >= maxFiles {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional omp session files skipped")
				return
			}
			out = append(out, fp)
		}
	}
	walk(root, 0)
	return out
}

func beforeSince(sess *contract.Session, sinceMillis int64) bool {
	if sinceMillis <= 0 || sess == nil {
		return false
	}
	ts := sess.EndedAt
	if ts == "" {
		ts = sess.StartedAt
	}
	if ts == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return false
	}
	return t.UnixMilli() < sinceMillis
}

// ── wrapper-side prompt/timestamp/outcome validation ────────────────

type ompRecord struct {
	header  map[string]any
	entries []map[string]any
}

func readOmpRecords(fp string) ompRecord {
	var rec ompRecord
	_ = sources.EachLine(fp, func(m map[string]any) bool {
		if m == nil {
			return true
		}
		typ := strings.ToLower(strings.TrimSpace(sources.Str(m, "type")))
		if typ == "session" {
			if rec.header == nil {
				rec.header = m
			}
			return true
		}
		if rec.header == nil {
			return true
		}
		if len(rec.entries) >= maxEntries {
			return false
		}
		rec.entries = append(rec.entries, m)
		return true
	})
	return rec
}

func ompInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || n < math.MinInt64 || n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case string:
		s := strings.TrimSpace(n)
		if s == "" {
			return 0, false
		}
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return i, true
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f == math.Trunc(f) {
			return int64(f), true
		}
	}
	return 0, false
}

func ompFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, !math.IsNaN(n) && !math.IsInf(n, 0)
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
	return 0, false
}

func ompTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		s := strings.TrimSpace(x)
		if s == "" || s == "0" || strings.EqualFold(s, "false") || strings.EqualFold(s, "null") {
			return false
		}
		return true
	case float64:
		return x != 0
	case int:
		return x != 0
	case int64:
		return x != 0
	case json.Number:
		n, err := x.Int64()
		return err == nil && n != 0
	case map[string]any:
		return len(x) > 0
	case []any:
		return len(x) > 0
	}
	return false
}

func parseOmpTime(v any) (time.Time, bool) {
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return time.Time{}, false
		}
		if parsed, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return parsed.UTC(), true
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return ompUnixTime(f), true
		}
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) {
			return time.Time{}, false
		}
		return ompUnixTime(t), true
	case int:
		return ompUnixTime(float64(t)), true
	case int64:
		return ompUnixTime(float64(t)), true
	case json.Number:
		if f, err := t.Float64(); err == nil {
			return ompUnixTime(f), true
		}
	}
	return time.Time{}, false
}

func ompUnixTime(v float64) time.Time {
	if v == 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return time.Time{}
	}
	ms := int64(v)
	if math.Abs(v) < 1e12 {
		ms = int64(math.Round(v * 1000))
	}
	return time.UnixMilli(ms).UTC()
}

func formatOmpTS(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func ompActiveEntries(entries []map[string]any, version int64) []map[string]any {
	if len(entries) == 0 {
		return nil
	}
	if version <= 1 {
		return entries
	}
	idIndex := make(map[string]int, len(entries))
	for i, entry := range entries {
		id := strings.TrimSpace(sources.Str(entry, "id"))
		if id == "" {
			id = fmt.Sprintf("@entry:%d", i)
		}
		idIndex[id] = i
	}
	visited := make([]bool, len(entries))
	var path []map[string]any
	cur := len(entries) - 1
	for cur >= 0 && cur < len(entries) && !visited[cur] {
		visited[cur] = true
		entry := entries[cur]
		path = append(path, entry)
		rawParent, hasParent := entry["parentId"]
		next := -1
		if !hasParent {
			if cur > 0 {
				next = cur - 1
			}
		} else if rawParent != nil {
			pid, _ := rawParent.(string)
			pid = strings.TrimSpace(pid)
			if pid != "" {
				if idx, ok := idIndex[pid]; ok && !visited[idx] {
					next = idx
				}
			}
		}
		cur = next
	}
	for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
		path[i], path[j] = path[j], path[i]
	}
	return path
}

func ompHeaderIsSubagent(header map[string]any) bool {
	if header == nil {
		return false
	}
	for _, key := range []string{"origin", "thread_source", "kind", "sourceKind", "source_kind", "role"} {
		if s, ok := header[key].(string); ok && strings.Contains(strings.ToLower(strings.TrimSpace(s)), "subagent") {
			return true
		}
	}
	for _, key := range []string{"isSubagent", "is_subagent", "subagent"} {
		if ompTruthy(header[key]) {
			return true
		}
	}
	if depth, ok := ompInt64(header["delegationDepth"]); ok && depth > 0 {
		return true
	}
	if depth, ok := ompInt64(header["delegation_depth"]); ok && depth > 0 {
		return true
	}
	if src := sources.Sub(header, "source"); src != nil {
		if sources.Sub(src, "subagent") != nil {
			return true
		}
		for _, key := range []string{"kind", "type", "name", "origin"} {
			if s, ok := src[key].(string); ok && strings.Contains(strings.ToLower(strings.TrimSpace(s)), "subagent") {
				return true
			}
		}
	}
	if s, ok := header["source"].(string); ok && strings.Contains(strings.ToLower(strings.TrimSpace(s)), "subagent") {
		return true
	}
	return false
}

func ompPromptMapEligible(m map[string]any) bool {
	if m == nil {
		return true
	}
	if v, exists := m["visibility"]; exists && v != nil {
		if s, ok := v.(string); !ok || strings.TrimSpace(s) != "" {
			return false
		}
	}
	for _, key := range []string{
		"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
		"synthetic", "is_synthetic", "isSynthetic", "auto_generated", "autoGenerated",
		"is_auto", "isAuto", "is_automated", "isAutomated", "automated",
		"isMeta", "is_meta", "auto", "generated", "rejected", "userRejected", "user_rejected",
	} {
		if ompTruthy(m[key]) {
			return false
		}
	}
	for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible"} {
		if v, exists := m[key]; exists && v != nil && !ompTruthy(v) {
			return false
		}
	}
	for _, key := range []string{"sender", "fromAgent", "from_agent"} {
		if v, exists := m[key]; exists && v != nil {
			return false
		}
	}
	for _, key := range []string{"hookEventName", "hookStatus", "hook_event_name", "hook_status"} {
		if strings.TrimSpace(sources.Str(m, key)) != "" {
			return false
		}
	}
	if source := strings.ToLower(strings.TrimSpace(sources.Str(m, "userMessageSource"))); source != "" {
		switch source {
		case "web", "desktop", "cli_tui", "cli_exec", "cli_acp", "slack", "jira", "linear",
			"microsoft-teams", "google-chat", "sessions_api", "api", "sdk", "ios", "imessage":
		default:
			return false
		}
	}
	for _, key := range []string{"metadata", "meta"} {
		if sub := sources.Sub(m, key); sub != nil && !ompPromptMapEligible(sub) {
			return false
		}
	}
	if role := strings.ToLower(strings.TrimSpace(sources.Str(m, "role"))); role != "" && role != "user" {
		return false
	}
	for _, key := range []string{"source", "sourceKind", "source_kind", "origin", "kind", "originKind"} {
		if s := strings.ToLower(strings.TrimSpace(sources.Str(m, key))); s != "" {
			switch s {
			case "system", "automation", "automated", "scheduled", "hook", "tool", "subagent",
				"agent", "synthetic", "background", "api", "sdk", "browser", "todo", "memory",
				"context", "wiki", "readiness", "injected", "plugin", "runtime", "runtime-context",
				"rules", "compaction", "fork", "assistant", "planner":
				return false
			}
		}
	}
	if src := sources.Sub(m, "source"); src != nil {
		if !ompPromptMapEligible(src) {
			return false
		}
	}
	if author := sources.Sub(m, "author"); author != nil {
		for _, key := range []string{"kind", "type", "role"} {
			switch strings.ToLower(strings.TrimSpace(sources.Str(author, key))) {
			case "agent", "assistant", "system", "subagent", "automation", "bot", "tool", "hook":
				return false
			}
		}
	}
	return true
}

func ompPromptEligible(entry, msg map[string]any) bool {
	if !ompPromptMapEligible(entry) || !ompPromptMapEligible(msg) {
		return false
	}
	if strings.TrimSpace(sources.Str(msg, "customType")) != "" ||
		strings.TrimSpace(sources.Str(msg, "custom_type")) != "" {
		return false
	}
	for _, key := range []string{"sender", "fromAgent", "from_agent"} {
		if v, exists := entry[key]; exists && v != nil {
			return false
		}
	}
	return true
}

func ompUserTexts(content any) []string {
	var texts []string
	acceptBlock := func(m map[string]any) {
		typ := strings.ToLower(strings.TrimSpace(sources.Str(m, "type")))
		if typ != "" && typ != "text" && typ != "input_text" {
			return
		}
		if !ompPromptMapEligible(m) {
			return
		}
		if s := sources.Str(m, "text"); strings.TrimSpace(s) != "" {
			texts = append(texts, s)
		}
	}
	switch v := content.(type) {
	case string:
		if strings.TrimSpace(v) != "" {
			texts = append(texts, v)
		}
	case []any:
		for _, raw := range v {
			switch item := raw.(type) {
			case string:
				if strings.TrimSpace(item) != "" {
					texts = append(texts, item)
				}
			case map[string]any:
				acceptBlock(item)
			}
		}
	case map[string]any:
		acceptBlock(v)
	}
	return texts
}

func stripOmpReminders(text string) string {
	s := text
	for steps := 0; steps < 32; steps++ {
		low := strings.ToLower(s)
		trimmed := strings.TrimLeft(low, " \t\r\n")
		if trimmed == "" {
			return ""
		}
		if strings.HasPrefix(trimmed, "[request interrupted") {
			return ""
		}
		offset := len(low) - len(trimmed)
		bestIdx := -1
		bestName := ""
		for _, name := range ompReminderBlocks {
			open := "<" + name
			idx := strings.Index(low[offset:], open)
			if idx < 0 {
				continue
			}
			idx += offset
			after := idx + len(open)
			if after < len(low) {
				c := low[after]
				if c != '>' && c != ' ' && c != '\t' && c != '\r' && c != '\n' {
					continue
				}
			}
			if bestIdx < 0 || idx < bestIdx {
				bestIdx = idx
				bestName = name
			}
		}
		if bestIdx < 0 {
			return strings.TrimSpace(s)
		}
		gtRel := strings.Index(low[bestIdx:], ">")
		if gtRel < 0 {
			return strings.TrimSpace(s[:bestIdx])
		}
		gt := bestIdx + gtRel
		closeNeedle := "</" + bestName
		closeRel := strings.Index(low[gt+1:], closeNeedle)
		if closeRel < 0 {
			return strings.TrimSpace(s[:bestIdx])
		}
		closeAbs := gt + 1 + closeRel + len(closeNeedle)
		gt2 := strings.Index(low[closeAbs:], ">")
		if gt2 < 0 {
			return strings.TrimSpace(s[:bestIdx])
		}
		s = s[:bestIdx] + " " + s[closeAbs+gt2+1:]
	}
	return strings.TrimSpace(s)
}

func ompIsSystemText(text string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(text))
	if trimmed == "" {
		return true
	}
	for _, prefix := range []string{"<system-reminder", "<system_reminder", "<local-command", "[request interrupted"} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

// ── safe scalar tool inputs ─────────────────────────────────────────

var ompMCPInputKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "patterns", "regex", "glob", "description",
	"name", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill",
}

var ompSafeInputKeys = []string{
	"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
	"notebook_path", "notebookPath", "target_file", "targetFile", "source_path",
	"destination_path", "url", "uri", "query", "queries", "search_term", "searchTerm",
	"pattern", "patterns", "regex", "include", "glob", "glob_pattern", "globPattern",
	"filePattern", "description", "title", "name", "id", "target", "agent_type",
	"agentType", "subagent_type", "subagentType", "task_id", "taskId", "capability",
	"skill", "mode", "operation", "server", "serverName", "tool", "tool_name",
	"toolName", "resource", "resource_uri",
}

func ompNormalizeToolName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if lower == "" {
		return ""
	}
	if lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp_") ||
		strings.HasPrefix(lower, "mcp__") || strings.Contains(lower, "mcptool") ||
		strings.HasPrefix(lower, "getmcptools") || strings.HasPrefix(lower, "listmcp") ||
		strings.HasPrefix(lower, "readmcp") {
		rest := lower
		switch {
		case strings.HasPrefix(rest, "mcp:"):
			rest = strings.TrimPrefix(rest, "mcp:")
		case strings.HasPrefix(rest, "mcp__"):
			rest = strings.TrimPrefix(rest, "mcp__")
		case strings.HasPrefix(rest, "mcp_"):
			rest = strings.TrimPrefix(rest, "mcp_")
		}
		rest = strings.NewReplacer("/", "__", ":", "__", ".", "__", "-", "_").Replace(rest)
		rest = strings.TrimLeft(rest, "_")
		if rest == "" {
			return "mcp"
		}
		return "mcp__" + rest
	}
	switch lower {
	case "bash", "shell", "terminal", "exec", "execute", "run_terminal_cmd", "run_command", "local_shell":
		return "bash"
	case "read", "read_file", "view", "cat", "readlints", "read_lints":
		return "read"
	case "write", "write_file", "create", "create_file":
		return "write"
	case "apply_patch", "applypatch", "patch":
		return "apply_patch"
	case "edit", "edit_file", "str_replace", "strreplace", "multiedit", "multi_edit",
		"editnotebook", "edit_notebook", "notebookedit", "delete":
		return "edit"
	case "grep", "search", "semantic_search", "codebase_search", "web_search":
		if lower == "web_search" {
			return "web_fetch"
		}
		return "grep"
	case "find", "glob", "ls", "list", "list_dir", "list_files":
		return "glob"
	case "webfetch", "web_fetch", "fetch", "fetch_url", "fetchurl":
		return "FetchURL"
	case "websearch", "x_search", "xsearch":
		return "web_fetch"
	case "task", "agent", "subagent", "delegate", "create_agent", "spawn_agent":
		return "subagent_actor"
	}
	return trimmed
}

func ompScalarValue(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x != math.Trunc(x) {
			return ""
		}
		return strconv.FormatInt(int64(x), 10)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case json.Number:
		return strings.TrimSpace(x.String())
	case []any:
		for _, item := range x {
			if s := ompScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func ompArgsMap(v any) (map[string]any, string) {
	switch x := v.(type) {
	case map[string]any:
		return x, ""
	case string:
		trimmed := strings.TrimSpace(x)
		if trimmed == "" {
			return nil, ""
		}
		if strings.HasPrefix(trimmed, `"`) {
			var decoded string
			if json.Unmarshal([]byte(trimmed), &decoded) == nil {
				return ompArgsMap(decoded)
			}
		}
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			var parsed any
			if json.Unmarshal([]byte(trimmed), &parsed) == nil {
				if m, ok := parsed.(map[string]any); ok {
					return m, ""
				}
				if s, ok := parsed.(string); ok {
					return nil, strings.TrimSpace(s)
				}
				return nil, ""
			}
			return nil, ""
		}
		return nil, trimmed
	}
	return nil, ""
}

func ompQuestionValue(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case []any:
		for _, item := range x {
			if s := ompQuestionValue(item); s != "" {
				return s
			}
		}
	case map[string]any:
		for _, key := range []string{"question", "header", "title", "text", "name", "description"} {
			if s := ompQuestionValue(x[key]); s != "" {
				return s
			}
		}
	}
	return ""
}

func ompQuestionInput(args map[string]any) string {
	for _, key := range []string{"questions", "questionnaire"} {
		if s := ompQuestionValue(args[key]); s != "" {
			return s
		}
	}
	for _, key := range []string{"question", "title", "name", "description"} {
		if s := ompScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func ompMCPInput(args map[string]any) string {
	for _, container := range []string{"arguments", "args", "params", "input"} {
		if nested, _ := ompArgsMap(args[container]); nested != nil {
			for _, key := range ompMCPInputKeys {
				if s := ompScalarValue(nested[key]); s != "" {
					return s
				}
			}
		}
	}
	for _, key := range ompMCPInputKeys {
		if s := ompScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func ompCommandValue(v any) string {
	switch c := v.(type) {
	case string:
		return strings.TrimSpace(c)
	case []any:
		var parts []string
		for _, raw := range c {
			switch item := raw.(type) {
			case string:
				parts = append(parts, item)
			case map[string]any:
				if s := firstNonEmpty(sources.Str(item, "value"), sources.Str(item, "text"), sources.Str(item, "command")); s != "" {
					parts = append(parts, s)
				} else {
					return ""
				}
			default:
				return ""
			}
		}
		if len(parts) == 0 {
			return ""
		}
		if len(parts) >= 3 {
			for i := 1; i < len(parts)-1; i++ {
				p := strings.TrimSpace(parts[i])
				if strings.HasPrefix(p, "-") && strings.Contains(strings.ToLower(p), "c") {
					return strings.Join(parts[i+1:], " ")
				}
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func ompPatchHeaderPath(text string) string {
	for _, line := range strings.Split(text, "\n") {
		for _, prefix := range []string{"*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: ", "*** Move to File: "} {
			if strings.HasPrefix(line, prefix) {
				if p := strings.TrimSpace(strings.TrimPrefix(line, prefix)); p != "" {
					return p
				}
			}
		}
	}
	return ""
}

func ompToolInput(name string, rawArgs any) string {
	norm := ompNormalizeToolName(name)
	lower := strings.ToLower(strings.TrimSpace(name))
	args, rawString := ompArgsMap(rawArgs)
	if norm == "bash" {
		if args != nil {
			for _, key := range []string{"command", "cmd", "script", "commandLine", "command_line", "shell_command", "argv"} {
				if s := ompCommandValue(args[key]); s != "" {
					return s
				}
			}
			return ""
		}
		return strings.TrimSpace(rawString)
	}
	if norm == "apply_patch" || strings.Contains(lower, "apply_patch") || strings.Contains(lower, "applypatch") || lower == "patch" {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := ompScalarValue(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"patch", "patchText", "patch_text", "input", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := ompPatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return ompPatchHeaderPath(rawString)
	}
	if strings.HasPrefix(norm, "mcp") || strings.HasPrefix(lower, "mcp") || lower == "mcp" || strings.Contains(lower, "mcptool") {
		if args != nil {
			return ompMCPInput(args)
		}
		return ""
	}
	isQuestion := strings.Contains(lower, "question") || strings.Contains(lower, "ask")
	if isQuestion && args != nil {
		if s := ompQuestionInput(args); s != "" {
			return s
		}
	}
	if args == nil {
		if rawString == "" {
			return ""
		}
		switch norm {
		case "read", "grep", "glob", "FetchURL", "web_fetch":
			return rawString
		case "subagent_actor":
			return ""
		default:
			if isQuestion {
				return rawString
			}
			return ""
		}
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := ompScalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch norm {
	case "read", "write", "edit":
		return get("path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
			"target_file", "targetFile", "notebook_path", "notebookPath")
	case "grep":
		return get("pattern", "patterns", "query", "regex", "path", "directory", "target_directory", "targetDirectory")
	case "glob":
		return get("glob_pattern", "globPattern", "pattern", "glob", "path", "directory", "target_directory", "targetDirectory")
	case "FetchURL", "web_fetch":
		if strings.Contains(lower, "search") {
			return get("search_term", "searchTerm", "query", "queries", "url", "uri")
		}
		return get("url", "uri", "query", "queries")
	case "subagent_actor":
		return get("description", "name", "title", "agent_type", "agentType", "subagent_type", "subagentType", "task_id", "taskId")
	}
	if isQuestion {
		if s := ompQuestionInput(args); s != "" {
			return s
		}
	}
	for _, key := range ompSafeInputKeys {
		if s := ompScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

// ── outcome inspection ──────────────────────────────────────────────

type ompOutcomeState struct {
	explicitExit     *int
	explicitDuration *int64
	hasError         bool
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	ack              bool
	success          bool
}

type ompResultOutcome struct {
	exit     *int
	duration *int64
	decision string
	ts       string
	tm       time.Time
}

func ompStatusString(raw any) string {
	switch x := raw.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		for _, key := range []string{"status", "state", "value", "name", "type"} {
			if s := strings.TrimSpace(sources.Str(x, key)); s != "" {
				return s
			}
		}
	}
	return ""
}

func (o *ompOutcomeState) applyStatusString(s string) {
	l := strings.ToLower(strings.TrimSpace(s))
	if l == "" {
		return
	}
	switch {
	case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"):
		o.denied = true
	case strings.Contains(l, "cancel"), strings.Contains(l, "interrupt"), strings.Contains(l, "abort"):
		o.cancelled = true
	case strings.Contains(l, "timeout"), strings.Contains(l, "timed_out"), strings.Contains(l, "timedout"):
		o.timedOut = true
	case strings.Contains(l, "background"), strings.Contains(l, "async"):
		o.background = true
	case strings.Contains(l, "acknowledg"), l == "ack":
		o.ack = true
	case strings.Contains(l, "error"), strings.Contains(l, "fail"):
		o.hasError = true
	case strings.Contains(l, "in_progress"), strings.Contains(l, "in-progress"), strings.Contains(l, "inprogress"),
		strings.Contains(l, "running"), strings.Contains(l, "pending"), strings.Contains(l, "queued"),
		strings.Contains(l, "waiting"), strings.Contains(l, "started"):
		o.inProgress = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"), strings.Contains(l, "accept"), strings.Contains(l, "approve"), l == "ok":
		o.success = true
	}
}

func ompSkipOutcomeKey(norm string) bool {
	switch norm {
	case "content", "nestedcalls", "nested_calls", "output", "stdout", "stderr", "text",
		"diff", "patch", "oldtext", "newtext", "oldstring", "newstring", "fulloutputpath",
		"prompt", "arguments", "input", "old", "new", "log", "script":
		return true
	}
	return false
}

func applyOmpOutcomeMap(m map[string]any, o *ompOutcomeState, depth int) {
	if m == nil || o == nil || depth > 8 {
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		raw := m[k]
		norm := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(strings.TrimSpace(k)))
		if strings.HasPrefix(norm, "elapsed") {
			if strings.Contains(norm, "second") {
				if f, ok := ompFloat(raw); ok && f >= 0 {
					if ms := int64(math.Round(f * 1000)); ms >= 0 && ms <= maxDurationMS {
						dv := ms
						o.explicitDuration = &dv
					}
				}
			} else if n, ok := ompInt64(raw); ok && n >= 0 && n <= maxDurationMS {
				dv := n
				o.explicitDuration = &dv
			} else if f, ok := ompFloat(raw); ok && f >= 0 {
				if ms := int64(math.Round(f)); ms >= 0 && ms <= maxDurationMS {
					dv := ms
					o.explicitDuration = &dv
				}
			}
			continue
		}
		switch norm {
		case "exit", "exitcode", "exitstatus", "returncode":
			if n, ok := ompInt64(raw); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
				cv := int(n)
				o.explicitExit = &cv
			}
		case "durationms", "duration", "elapsedms", "elapsed", "totaldurationms", "latencyms":
			if n, ok := ompInt64(raw); ok && n >= 0 && n <= maxDurationMS {
				dv := n
				o.explicitDuration = &dv
			}
		case "durationseconds", "elapsedseconds", "walltimeseconds", "walltime":
			if f, ok := ompFloat(raw); ok && f >= 0 {
				ms := int64(math.Round(f * 1000))
				if ms >= 0 && ms <= maxDurationMS {
					dv := ms
					o.explicitDuration = &dv
				}
			}
		case "iserror", "haserror":
			if ompTruthy(raw) {
				o.hasError = true
			}
		case "error":
			if ompTruthy(raw) || sources.Sub(m, k) != nil {
				o.hasError = true
			}
		case "success":
			if b, ok := raw.(bool); ok {
				if !b {
					o.hasError = true
				} else {
					o.success = true
				}
			}
		case "userrejected", "rejected", "declined", "denied", "permissiondenied":
			if ompTruthy(raw) || sources.Sub(m, k) != nil {
				o.denied = true
			}
		case "cancelled", "canceled", "interrupted", "aborted":
			if ompTruthy(raw) {
				o.cancelled = true
			}
		case "timedout", "timeout":
			if ompTruthy(raw) || sources.Sub(m, k) != nil {
				o.timedOut = true
			}
		case "background", "isbackground", "backgrounded", "runinbackground":
			if ompTruthy(raw) {
				o.background = true
			}
		case "inprogress", "running":
			if ompTruthy(raw) {
				o.inProgress = true
			}
		case "acknowledgementtype", "acknowledgmenttype", "acktype":
			if s := ompStatusString(raw); s != "" {
				o.ack = true
				o.applyStatusString(s)
			}
		case "status", "outcome", "state":
			if s := ompStatusString(raw); s != "" {
				o.applyStatusString(s)
			}
		case "code", "name", "reason":
			if s, ok := raw.(string); ok {
				l := strings.ToLower(s)
				if strings.Contains(l, "denied") || strings.Contains(l, "deny") ||
					strings.Contains(l, "rejected") || strings.Contains(l, "declined") {
					o.denied = true
				}
				if strings.Contains(l, "timedout") || strings.Contains(l, "timed_out") || strings.Contains(l, "timeout") {
					o.timedOut = true
				}
				if strings.Contains(l, "cancel") || strings.Contains(l, "abort") || strings.Contains(l, "interrupt") {
					o.cancelled = true
				}
			}
		}
		if depth >= 8 || ompSkipOutcomeKey(norm) {
			continue
		}
		switch v := raw.(type) {
		case map[string]any:
			applyOmpOutcomeMap(v, o, depth+1)
		case []any:
			for _, item := range v {
				if sub, ok := item.(map[string]any); ok {
					applyOmpOutcomeMap(sub, o, depth+1)
				}
			}
		}
	}
}

func ompOutcomeText(msg map[string]any) string {
	var b strings.Builder
	appendText := func(s string) {
		if s == "" || b.Len() >= maxResultText {
			return
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		if len(s) > maxResultText-b.Len() {
			s = s[:maxResultText-b.Len()]
		}
		b.WriteString(s)
	}
	appendText(ompContentText(msg["content"]))
	for _, key := range []string{"output", "stderr", "stdout", "error", "error_message", "message"} {
		switch v := msg[key].(type) {
		case string:
			appendText(v)
		case map[string]any:
			for _, k := range []string{"message", "error", "reason", "text"} {
				if s := sources.Str(v, k); s != "" {
					appendText(s)
				}
			}
		}
	}
	return b.String()
}

func ompContentText(content any) string {
	switch v := content.(type) {
	case string:
		return v
	case map[string]any:
		return sources.Str(v, "text")
	case []any:
		var parts []string
		for _, raw := range v {
			if s := ompContentText(raw); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

func ompApplyTextMarkers(out *ompOutcomeState, text string) {
	if text == "" || out == nil {
		return
	}
	lower := strings.ToLower(text)
	for _, marker := range []string{
		"the user has declined", "user declined", "declined by user", "the user has rejected",
		"user rejected", "rejected by user", "permission denied", "denied by user",
		"denied by the user", "the user has denied", "user denied", "request was rejected",
		"user denied permission",
	} {
		if strings.Contains(lower, marker) {
			out.denied = true
			break
		}
	}
	for _, marker := range []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:", "timed out", "timeout"} {
		if strings.Contains(lower, marker) {
			out.timedOut = true
			break
		}
	}
	for _, marker := range []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
		"cancelled", "canceled", "aborted",
	} {
		if strings.Contains(lower, marker) {
			out.cancelled = true
			break
		}
	}
	for _, marker := range []string{"background shell started", "moved to background", "running in background", "backgrounded", "background job", "in background"} {
		if strings.Contains(lower, marker) {
			out.background = true
			break
		}
	}
	for _, marker := range []string{"still running", "in progress", "acknowledg", "command accepted", "job started", "pending", "queued", "waiting"} {
		if strings.Contains(lower, marker) {
			if strings.Contains(lower, "acknowledg") || strings.Contains(lower, "accepted") || strings.Contains(lower, "started") {
				out.ack = true
			} else {
				out.inProgress = true
			}
			break
		}
	}
}

func ompNoExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "command was aborted before completion", "command aborted",
		"operation aborted", "interrupted", "canceled", "cancelled", "deadline exceeded",
		"terminated without an exit code", "exit code is undefined", "exit status is unknown",
		"exit code: <undefined", "exit status: <undefined", "exit code: undefined",
		"exit status: undefined", "took longer than expected", "unknown exit code",
		"in progress", "still running", "acknowledg", "command accepted",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func ompLastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := ompExitCodeRe.FindAllStringSubmatch(text, -1)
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

func inspectOmpResult(msg map[string]any, kind string, bashExecution bool) ompResultOutcome {
	var out ompOutcomeState
	if ompTruthy(msg["isError"]) || ompTruthy(msg["is_error"]) {
		out.hasError = true
	}
	applyOmpOutcomeMap(msg, &out, 0)
	for _, key := range []string{"metadata", "result", "output", "toolUseResult", "tool_use_result", "details"} {
		if sub := sources.Sub(msg, key); sub != nil {
			applyOmpOutcomeMap(sub, &out, 0)
		}
	}
	text := ompOutcomeText(msg)
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	if trimmed := strings.TrimSpace(text); strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(trimmed), &obj) == nil && obj != nil {
			applyOmpOutcomeMap(obj, &out, 0)
		}
	}
	ompApplyTextMarkers(&out, text)
	lower := strings.ToLower(text)
	bashCancelled := bashExecution && (out.cancelled || ompTruthy(msg["cancelled"]) || ompTruthy(msg["canceled"]))
	var exit *int
	if bashCancelled {
		exit = nil
	} else if out.explicitExit != nil {
		if *out.explicitExit >= math.MinInt32 && *out.explicitExit <= math.MaxInt32 {
			v := *out.explicitExit
			exit = &v
		}
	} else if out.denied {
		v := 1
		exit = &v
	} else if out.timedOut || out.cancelled || out.background || out.inProgress || out.ack {
		exit = nil
	} else if kind == "bash" {
		if code, ok := ompLastExitCode(text); ok {
			v := code
			exit = &v
		} else if ompNoExitAcknowledgement(lower) {
			exit = nil
		} else if out.hasError {
			v := 1
			exit = &v
		} else if !bashExecution {
			v := 0
			exit = &v
		}
	} else if out.hasError {
		v := 1
		exit = &v
	}
	var duration *int64
	if out.explicitDuration != nil && *out.explicitDuration >= 0 && *out.explicitDuration <= maxDurationMS {
		v := *out.explicitDuration
		duration = &v
	}
	decision := ""
	if out.denied {
		decision = "deny"
	}
	return ompResultOutcome{exit: exit, duration: duration, decision: decision}
}

// ── wrapper post-processing ─────────────────────────────────────────

type ompCallInfo struct {
	name string
	args any
	tm   time.Time
	ts   string
}

func postProcessOmpSession(sess *contract.Session, fp string, info os.FileInfo) {
	if sess == nil {
		return
	}
	rec := readOmpRecords(fp)
	if rec.header == nil {
		return
	}
	version := int64(1)
	if v, ok := rec.header["version"]; ok && v != nil {
		n, ok := ompInt64(v)
		if !ok || n < 1 {
			return
		}
		version = n
	}
	active := ompActiveEntries(rec.entries, version)
	if len(active) == 0 {
		return
	}
	fileTm := time.Time{}
	if info != nil {
		fileTm = info.ModTime().UTC()
	}
	externalID := strings.TrimSpace(sources.Str(rec.header, "id"))
	if externalID == "" {
		externalID = sess.ExternalSessionID
	}
	subagent := ompHeaderIsSubagent(rec.header)
	scanPrompt := !subagent
	prompts := sources.NewPromptScanner()

	headerTm, hasHeaderTm := parseOmpTime(rec.header["timestamp"])
	var startedTm, endedTm time.Time
	updateBounds := func(tm time.Time, ok bool) {
		if !ok || tm.IsZero() {
			return
		}
		if startedTm.IsZero() || tm.Before(startedTm) {
			startedTm = tm
		}
		if endedTm.IsZero() || tm.After(endedTm) {
			endedTm = tm
		}
	}
	updateBounds(headerTm, hasHeaderTm)
	lastTm := headerTm
	if !hasHeaderTm {
		lastTm = fileTm
	}

	entryTimeByID := map[string]time.Time{}
	callInfo := map[string]ompCallInfo{}
	resultInfo := map[string]ompResultOutcome{}
	callSeq := 0

	for entryIndex, entry := range active {
		typ := strings.ToLower(strings.TrimSpace(sources.Str(entry, "type")))
		entryID := strings.TrimSpace(sources.Str(entry, "id"))
		msg := sources.Sub(entry, "message")
		tm, hasTm := parseOmpTime(entry["timestamp"])
		if !hasTm && msg != nil {
			tm, hasTm = parseOmpTime(msg["timestamp"])
		}
		if hasTm {
			lastTm = tm
			updateBounds(tm, true)
		} else {
			tm = lastTm
		}
		ts := formatOmpTS(tm)
		if entryID != "" {
			entryTimeByID[entryID] = tm
		}
		switch typ {
		case "message":
			if msg == nil {
				continue
			}
			role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
			switch role {
			case "user":
				if scanPrompt && ompPromptEligible(entry, msg) {
					for _, text := range ompUserTexts(msg["content"]) {
						cleaned := strings.TrimSpace(stripOmpReminders(text))
						if cleaned == "" || strings.HasPrefix(cleaned, "<") || ompIsSystemText(cleaned) {
							continue
						}
						prompts.ScanText(cleaned)
					}
				}
			case "assistant":
				calls := ompAssistantCalls(msg)
				for _, call := range calls {
					name := strings.TrimSpace(call.name)
					if name == "" {
						continue
					}
					callID := strings.TrimSpace(call.id)
					if callID == "" {
						callSeq++
						callID = fmt.Sprintf("pi:call:%d", callSeq)
					}
					key := strings.ToLower(callID)
					if _, exists := callInfo[key]; exists {
						continue
					}
					callInfo[key] = ompCallInfo{name: name, args: call.args, tm: tm, ts: ts}
				}
			case "toolresult", "tool_result", "tool":
				toolName := strings.TrimSpace(sources.Str(msg, "toolName"))
				callID := firstNonEmpty(
					sources.Str(msg, "toolCallId"),
					sources.Str(msg, "tool_call_id"),
					sources.Str(msg, "toolCallID"),
				)
				if callID != "" {
					key := strings.ToLower(strings.TrimSpace(callID))
					if _, exists := resultInfo[key]; !exists {
						kind := ""
						if ci, ok := callInfo[key]; ok {
							kind, _, _, _ = sources.Classify(ompNormalizeToolName(ci.name), "")
						} else if toolName != "" {
							kind, _, _, _ = sources.Classify(ompNormalizeToolName(toolName), "")
						}
						outcome := inspectOmpResult(msg, kind, false)
						outcome.tm = tm
						outcome.ts = ts
						resultInfo[key] = outcome
					}
				}
			case "bashexecution", "bash_execution":
				command := strings.TrimSpace(sources.Str(msg, "command"))
				if command == "" {
					continue
				}
				callID := entryID
				if callID == "" {
					callID = fmt.Sprintf("%s:bash:%d", externalID, entryIndex)
				}
				key := strings.ToLower(callID)
				if _, exists := callInfo[key]; !exists {
					callInfo[key] = ompCallInfo{name: "bash", args: command, tm: tm, ts: ts}
				}
				if _, exists := resultInfo[key]; !exists {
					outcome := inspectOmpResult(msg, "bash", true)
					outcome.tm = tm
					outcome.ts = ts
					resultInfo[key] = outcome
				}
			}
		}
	}

	if startedTm.IsZero() {
		if hasHeaderTm {
			startedTm = headerTm
		} else {
			startedTm = fileTm
		}
	}
	if endedTm.IsZero() {
		endedTm = startedTm
	}
	if endedTm.Before(startedTm) {
		endedTm = startedTm
	}
	sess.StartedAt = formatOmpTS(startedTm)
	sess.EndedAt = formatOmpTS(endedTm)
	sess.PromptSecrets = prompts.Hits()
	if subagent {
		subID := redact.Cap(redact.Text(externalID), 200)
		if sess.SubAgentID == "" {
			sess.SubAgentID = subID
		}
	}
	if sess.ParentSessionID == "" {
		parentCandidates := []string{}
		for _, key := range []string{"parentSession", "parent_session", "parentSessionId", "parent_session_id", "parentId", "parent_id"} {
			parentCandidates = append(parentCandidates, sources.Str(rec.header, key))
		}
		if src := sources.Sub(rec.header, "source"); src != nil {
			if sub := sources.Sub(src, "subagent"); sub != nil {
				if spawn := sources.Sub(sub, "thread_spawn"); spawn != nil {
					parentCandidates = append(parentCandidates,
						sources.Str(spawn, "parent_thread_id"), sources.Str(spawn, "parentThreadId"))
				}
				parentCandidates = append(parentCandidates, sources.Str(sub, "parent_thread_id"), sources.Str(sub, "parentSessionId"))
			}
		}
		for _, candidate := range parentCandidates {
			rawParent := strings.TrimSpace(candidate)
			if rawParent == "" || strings.EqualFold(rawParent, externalID) {
				continue
			}
			rawParent = strings.TrimSuffix(strings.TrimSuffix(rawParent, ".zstd"), ".zst")
			if i := strings.LastIndexAny(rawParent, `/\`); i >= 0 {
				rawParent = rawParent[i+1:]
			}
			rawParent = strings.TrimSuffix(rawParent, ".jsonl")
			if i := strings.LastIndex(rawParent, "_"); i >= 0 && i+1 < len(rawParent) {
				rawParent = rawParent[i+1:]
			}
			if rawParent != "" && !strings.EqualFold(rawParent, externalID) {
				sess.ParentSessionID = sources.SessionID(slug, redact.Cap(redact.Text(rawParent), 200))
			}
			break
		}
	}

	for key := range resultInfo {
		ri := resultInfo[key]
		if ri.duration != nil || ri.tm.IsZero() {
			continue
		}
		ci, ok := callInfo[key]
		if !ok || ci.tm.IsZero() || !ri.tm.After(ci.tm) {
			continue
		}
		ms := ri.tm.Sub(ci.tm).Milliseconds()
		if ms > 0 && ms <= maxDurationMS {
			d := ms
			ri.duration = &d
			resultInfo[key] = ri
		}
	}

	for i := range sess.Turns {
		turn := &sess.Turns[i]
		if turn.TurnID == "session_rollup" {
			turn.TS = sess.EndedAt
			continue
		}
		if tm, ok := entryTimeByID[turn.TurnID]; ok && !tm.IsZero() {
			turn.TS = formatOmpTS(tm)
		}
	}
	for i := range sess.Actions {
		a := &sess.Actions[i]
		if subagent && a.SubAgentID == "" {
			if sess.SubAgentID != "" {
				a.SubAgentID = sess.SubAgentID
			}
		}
		key := strings.ToLower(strings.TrimSpace(a.ToolCallID))
		isResult := a.EventType == "command.result" || a.EventType == "tool.result"
		if isResult {
			if ri, ok := resultInfo[key]; ok {
				if ri.ts != "" {
					a.TS = ri.ts
				}
				if ri.exit != nil {
					v := *ri.exit
					a.ExitCode = &v
				} else {
					a.ExitCode = nil
				}
				if ri.duration != nil && *ri.duration >= 0 && *ri.duration <= maxDurationMS {
					v := *ri.duration
					a.DurationMS = &v
				} else {
					a.DurationMS = nil
				}
				a.Decision = ri.decision
			}
			continue
		}
		if ci, ok := callInfo[key]; ok {
			if ci.ts != "" {
				a.TS = ci.ts
			}
			normalized := ompNormalizeToolName(ci.name)
			rawInput := ompToolInput(ci.name, ci.args)
			kind, class, input, signals := sources.Classify(normalized, rawInput)
			a.Kind = kind
			a.ToolClass = class
			a.Input = input
			a.RiskSignals = signals
			a.EventType = contract.DefaultEventType(kind)
			a.TargetHost = ""
			a.TargetPath = ""
			if kind == "fetch" {
				a.TargetHost = sources.TargetHost(input)
			}
			if kind == "read" || kind == "edit" || kind == "write" {
				a.TargetPath = sources.TargetPath(input)
			}
		}
	}
}

type ompCallSpec struct {
	name string
	id   string
	args any
}

func ompAssistantCalls(msg map[string]any) []ompCallSpec {
	var calls []ompCallSpec
	switch v := msg["content"].(type) {
	case []any:
		for _, raw := range v {
			block, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
			if typ != "toolcall" && typ != "tool_call" {
				continue
			}
			name := strings.TrimSpace(sources.Str(block, "name"))
			if name == "" {
				continue
			}
			args := block["arguments"]
			if args == nil {
				args = block["input"]
			}
			calls = append(calls, ompCallSpec{name: name, id: strings.TrimSpace(sources.Str(block, "id")), args: args})
		}
	}
	for _, key := range []string{"tool_calls", "toolCalls"} {
		arr, ok := msg[key].([]any)
		if !ok {
			continue
		}
		for _, raw := range arr {
			m, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			name := strings.TrimSpace(sources.Str(m, "name"))
			args := m["arguments"]
			if args == nil {
				args = m["input"]
			}
			if fn := sources.Sub(m, "function"); fn != nil {
				if name == "" {
					name = strings.TrimSpace(sources.Str(fn, "name"))
				}
				if args == nil {
					args = fn["arguments"]
				}
			}
			if name == "" {
				continue
			}
			calls = append(calls, ompCallSpec{
				name: name,
				id:   firstNonEmpty(sources.Str(m, "id"), sources.Str(m, "toolCallId"), sources.Str(m, "tool_call_id")),
				args: args,
			})
		}
	}
	return calls
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
