// Package vscode reads Copilot Chat sessions from VS Code-family editors
// (Code, Insiders, VSCodium, remote/server agent folders, and their empty-window
// and transferred-session stores).
//
// Two chat artifact formats are supported:
//   - .json snapshots (pre-1.109): {sessionId, creationDate, lastMessageDate,
//     requests, ...}
//   - .jsonl mutation logs (1.109+): append-only CRDT operations
//     {kind, k?, v, i?}: kind 0 initializes the root, kind 1 sets a key-path,
//     kind 2 pushes array values (optional i truncates first), kind 3 deletes
//     (array slots become null and keep their index). Replaying reconstructs
//     the snapshot shape; .jsonl wins over .json for the same base.
//   - Optional extension transcripts under
//     workspaceStorage/<hash>/GitHub.copilot-chat/transcripts/*.jsonl with
//     session.start/user.message/assistant.message/tool.execution_start/
//     tool.execution_complete/assistant.turn_end records.
//
// Prompt-secret scanning is limited to visible human prompt text in root
// sessions: request message string/text (or only parts with kind "text") and
// transcript user.message content. System-initiated, hidden,
// request-source-tagged, confirmation, and labelled synthetic requests are
// excluded, as are variable/attachment values, assistant text, reasoning,
// tool arguments/outputs, edit groups, and raw JSON.
//
// Token counters preserve recorded input/output values and only report cache
// buckets when explicitly present. Models prefer result.metadata.resolvedModel
// over modelId and retain the raw slug while inferring a provider. Tool
// invocations become classified actions with native toolCallId/toolId values
// and safe scalar inputs only (executed terminal commands, safe tool-family
// keys, apply_patch header paths, safe MCP scalars; never prompts, file
// contents, edit hunks, message text, or outputs), paired with result actions
// for completed/terminal invocations carrying explicit terminal state,
// in-memory exit-code text fallback, denied/error defaults, and explicit or
// startedAt/completedAt durations.
//
// Symlinked/non-regular artifacts are refused, discovery and parsing are
// bounded, and failures emit content-free diagnostics.
package vscode

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "vscode"

const (
	maxSessions        = 2000
	maxFiles           = 4000
	maxWalkDepth       = 3
	maxFileBytes       = 32 * 1024 * 1024
	maxOps             = 200_000
	maxTurns           = 2000
	maxActions         = 5000
	maxCRDTIndex       = 100_000
	maxDurationMS      = 31_536_000_000
	maxResultText      = 256 * 1024
	maxPartsPerRequest = 2000
	maxTranscriptTurns = 2000
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Process exited with code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to) File: (.+?)\s*$`)
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, userRoot := range vscodeUserRoots() {
		if isRealDir(filepath.Join(userRoot, "workspaceStorage")) ||
			isRealDir(filepath.Join(userRoot, "globalStorage", "emptyWindowChatSessions")) ||
			isRealDir(filepath.Join(userRoot, "globalStorage", "transferredChatSessions")) {
			return true
		}
		if dir := findTranscriptRoot(filepath.Join(userRoot, "globalStorage")); dir != "" {
			_ = dir
			return true
		}
	}
	return false
}

func isRealDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

// vscodeUserRoots derives every User data directory from registry candidates,
// including env-aware host paths, even when workspaceStorage itself is absent
// while sibling globalStorage session stores exist.
func vscodeUserRoots() []string {
	bundle := paths.Find("vscode.workspaceStorage")
	if bundle == nil {
		return nil
	}
	osName := paths.CurrentOS()
	var out []string
	seen := map[string]bool{}
	addRoot := func(userRoot string) {
		clean := filepath.Clean(userRoot)
		if clean == "" || seen[clean] {
			return
		}
		seen[clean] = true
		out = append(out, clean)
	}
	for _, tmpl := range bundle.Candidates[osName] {
		wsRoot := paths.ExpandFor(tmpl, osName)
		if wsRoot == "" {
			continue
		}
		addRoot(filepath.Dir(wsRoot))
	}
	// On Linux the registry prefers XDG_CONFIG_HOME when set. If that override
	// has no VS Code user directory yet (for example a CI environment exporting
	// an unrelated XDG_CONFIG_HOME), also probe the standard ~/.config roots so
	// existing stores and path-isolation tests still resolve. When the override
	// does hold editor storage it remains authoritative.
	if osName == paths.Linux && strings.TrimSpace(os.Getenv("VSCODE_APPDATA")) == "" {
		if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" && filepath.IsAbs(xdg) {
			hasXDGStore := false
			for _, editor := range []string{"Code", "Code - Insiders", "VSCodium"} {
				if pathExists(filepath.Join(xdg, editor, "User")) {
					hasXDGStore = true
					break
				}
			}
			if !hasXDGStore {
				base := paths.ExpandFor("{appsup}", osName)
				for _, editor := range []string{"Code", "Code - Insiders", "VSCodium"} {
					addRoot(filepath.Join(base, editor, "User"))
				}
			}
		}
	}
	return out
}

type vscodeFile struct {
	path       string
	base       string
	rank       int
	isJSONL    bool
	transcript bool
	mtimeMS    int64
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	var chatFiles, transcriptFiles []vscodeFile
	seenPaths := map[string]bool{}
	chatIdx := map[string]int{}
	transcriptIdx := map[string]int{}
	filesSeen := 0
	limitReported := false
	reportLimit := func(msg string) {
		if limitReported {
			return
		}
		limitReported = true
		diag.AddCount("parse-limit-reached", 1, msg)
	}

	for _, userRoot := range vscodeUserRoots() {
		if dir := filepath.Join(userRoot, "workspaceStorage"); pathExists(dir) {
			info, err := os.Lstat(dir)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "VS Code workspace storage root could not be inspected")
			} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				diag.AddCount("unsafe-vscode-artifact", 1, "symlinked or non-regular VS Code workspace storage root refused")
			} else {
				entries, err := os.ReadDir(dir)
				if err != nil {
					diag.AddCount("unreadable-file", 1, "VS Code workspace storage directory could not be read")
				} else {
					sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
					for _, entry := range entries {
						name := entry.Name()
						if strings.HasPrefix(name, ".") {
							continue
						}
						hashDir := filepath.Join(dir, name)
						hashInfo, err := os.Lstat(hashDir)
						if err != nil {
							diag.AddCount("unreadable-file", 1, "VS Code workspace entry could not be inspected")
							continue
						}
						if hashInfo.Mode()&os.ModeSymlink != 0 {
							diag.AddCount("unsafe-vscode-artifact", 1, "symlinked VS Code workspace entry refused")
							continue
						}
						if !hashInfo.IsDir() {
							continue
						}
						collectChatDir(filepath.Join(hashDir, "chatSessions"), false, 0, &chatFiles, chatIdx, seenPaths, &filesSeen, diag, reportLimit)
						collectTranscriptHost(hashDir, &transcriptFiles, transcriptIdx, seenPaths, &filesSeen, diag, reportLimit)
					}
				}
			}
		}

		globalRoot := filepath.Join(userRoot, "globalStorage")
		collectChatDir(filepath.Join(globalRoot, "emptyWindowChatSessions"), false, 0, &chatFiles, chatIdx, seenPaths, &filesSeen, diag, reportLimit)
		collectChatDir(filepath.Join(globalRoot, "transferredChatSessions"), false, 0, &chatFiles, chatIdx, seenPaths, &filesSeen, diag, reportLimit)
		collectTranscriptHost(globalRoot, &transcriptFiles, transcriptIdx, seenPaths, &filesSeen, diag, reportLimit)
	}

	var out []contract.Session
	seenSessions := map[string]bool{}
	appendSession := func(sess *contract.Session) bool {
		if sess == nil {
			return true
		}
		if len(out) >= maxSessions {
			reportLimit("additional VS Code sessions skipped")
			return false
		}
		key := strings.ToLower(strings.TrimSpace(sess.ExternalSessionID))
		if key != "" && seenSessions[key] {
			return true
		}
		if key != "" {
			seenSessions[key] = true
		}
		if beforeSince(sess, opts.SinceMillis) {
			return true
		}
		out = append(out, *sess)
		return len(out) < maxSessions
	}

	for _, f := range chatFiles {
		if len(out) >= maxSessions {
			reportLimit("additional VS Code sessions skipped")
			break
		}
		root := loadChatRoot(f.path, diag)
		if root == nil {
			continue
		}
		sess := buildChatSession(root, f.base, f.path, f.mtimeMS, opts)
		if sess == nil {
			continue
		}
		if !appendSession(sess) {
			break
		}
	}
	for _, f := range transcriptFiles {
		if len(out) >= maxSessions {
			reportLimit("additional VS Code sessions skipped")
			break
		}
		baseKey := strings.ToLower(f.base)
		if baseKey != "" && seenSessions[baseKey] {
			continue
		}
		sess := parseTranscriptFile(f.path, f.base, f.mtimeMS, opts)
		if sess == nil {
			continue
		}
		if !appendSession(sess) {
			break
		}
	}
	return out, nil
}

func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil || !os.IsNotExist(err)
}

func collectChatDir(dir string, transcript bool, depth int, list *[]vscodeFile, idx map[string]int, seenPaths map[string]bool, filesSeen *int, diag *sources.Diagnostics, reportLimit func(string)) {
	if dir == "" {
		return
	}
	info, err := os.Lstat(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "VS Code session directory could not be inspected")
		}
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		diag.AddCount("unsafe-vscode-artifact", 1, "symlinked or non-regular VS Code session directory refused")
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "VS Code session directory could not be read")
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		full := filepath.Join(dir, name)
		finfo, err := os.Lstat(full)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "VS Code session artifact could not be inspected")
			continue
		}
		if finfo.Mode()&os.ModeSymlink != 0 {
			if transcript || isChatArtifactName(name) {
				diag.AddCount("unsafe-vscode-artifact", 1, "symlinked VS Code session artifact refused")
			}
			continue
		}
		if finfo.IsDir() {
			if depth >= maxWalkDepth {
				reportLimit("additional VS Code session directories skipped")
				continue
			}
			collectChatDir(full, transcript, depth+1, list, idx, seenPaths, filesSeen, diag, reportLimit)
			continue
		}
		if !finfo.Mode().IsRegular() {
			if (!transcript && isChatArtifactName(name)) || (transcript && isTranscriptArtifactName(name)) {
				diag.AddCount("unsafe-vscode-artifact", 1, "non-regular VS Code session artifact refused")
			}
			continue
		}
		var base string
		var rank int
		var isJSONL bool
		var ok bool
		if transcript {
			base, rank, isJSONL, ok = transcriptArtifactInfo(name)
		} else {
			base, rank, isJSONL, ok = chatArtifactInfo(name)
		}
		if !ok {
			continue
		}
		if *filesSeen >= maxFiles {
			reportLimit("additional VS Code session files skipped")
			return
		}
		cleanPath := filepath.Clean(full)
		if seenPaths[cleanPath] {
			continue
		}
		seenPaths[cleanPath] = true
		*filesSeen++
		f := vscodeFile{
			path: cleanPath, base: base, rank: rank, isJSONL: isJSONL,
			transcript: transcript, mtimeMS: finfo.ModTime().UnixMilli(),
		}
		key := filepath.Dir(cleanPath) + "\x00" + strings.ToLower(base)
		if existing, exists := idx[key]; exists {
			if f.rank < (*list)[existing].rank {
				(*list)[existing] = f
			}
			continue
		}
		idx[key] = len(*list)
		*list = append(*list, f)
	}
}

func collectTranscriptHost(baseDir string, list *[]vscodeFile, idx map[string]int, seenPaths map[string]bool, filesSeen *int, diag *sources.Diagnostics, reportLimit func(string)) {
	host := ""
	for _, candidate := range []string{"GitHub.copilot-chat", "github.copilot-chat"} {
		path := filepath.Join(baseDir, candidate)
		info, err := os.Lstat(path)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-file", 1, "VS Code Copilot transcripts folder could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-vscode-artifact", 1, "symlinked or non-regular VS Code Copilot transcripts folder refused")
			continue
		}
		host = path
		break
	}
	if host == "" {
		return
	}
	collectChatDir(filepath.Join(host, "transcripts"), true, 0, list, idx, seenPaths, filesSeen, diag, reportLimit)
}

func findTranscriptRoot(baseDir string) string {
	for _, candidate := range []string{"GitHub.copilot-chat", "github.copilot-chat"} {
		host := filepath.Join(baseDir, candidate)
		if !isRealDir(host) {
			continue
		}
		dir := filepath.Join(host, "transcripts")
		if isRealDir(dir) {
			return dir
		}
	}
	return ""
}

func isCompressedName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".zst") || strings.HasSuffix(lower, ".zstd")
}

func stripCompression(name string) (string, bool) {
	lower := strings.ToLower(name)
	for _, suffix := range []string{".zstd", ".zst"} {
		if strings.HasSuffix(lower, suffix) {
			return name[:len(name)-len(suffix)], true
		}
	}
	return name, false
}

func chatArtifactInfo(name string) (base string, rank int, isJSONL bool, ok bool) {
	stripped, compressed := stripCompression(name)
	lower := strings.ToLower(stripped)
	switch {
	case strings.HasSuffix(lower, ".jsonl"):
		base = stripped[:len(stripped)-len(".jsonl")]
		isJSONL = true
		rank = 0
		if compressed {
			rank = 1
		}
	case strings.HasSuffix(lower, ".json"):
		base = stripped[:len(stripped)-len(".json")]
		isJSONL = false
		rank = 2
		if compressed {
			rank = 3
		}
	default:
		return "", 0, false, false
	}
	if strings.TrimSpace(base) == "" {
		return "", 0, false, false
	}
	return base, rank, isJSONL, true
}

func transcriptArtifactInfo(name string) (base string, rank int, isJSONL bool, ok bool) {
	stripped, compressed := stripCompression(name)
	lower := strings.ToLower(stripped)
	if !strings.HasSuffix(lower, ".jsonl") {
		return "", 0, false, false
	}
	base = stripped[:len(stripped)-len(".jsonl")]
	if strings.TrimSpace(base) == "" {
		return "", 0, false, false
	}
	rank = 0
	if compressed {
		rank = 1
	}
	return base, rank, true, true
}

func isChatArtifactName(name string) bool {
	_, _, _, ok := chatArtifactInfo(name)
	return ok
}

func isTranscriptArtifactName(name string) bool {
	_, _, _, ok := transcriptArtifactInfo(name)
	return ok
}

// Legacy helpers kept for package compatibility.
func isChatFile(name string) bool { return isChatArtifactName(name) }

func isJSONLArtifact(name string) bool {
	stripped, _ := stripCompression(name)
	return strings.HasSuffix(strings.ToLower(stripped), ".jsonl")
}

// ── artifact reading / CRDT replay ──────────────────────────────────

func loadChatRoot(fp string, diag *sources.Diagnostics) map[string]any {
	_, _, isJSONL, ok := chatArtifactInfo(filepath.Base(fp))
	if !ok {
		return nil
	}
	if isJSONL {
		return replayChatJSONL(fp, diag)
	}
	data, ok := readArtifactBytes(fp, diag)
	if !ok {
		return nil
	}
	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		diag.AddCount("malformed-session-json", 1, "VS Code session JSON skipped")
		return nil
	}
	doc, ok := root.(map[string]any)
	if !ok || doc == nil {
		diag.AddCount("malformed-session-json", 1, "VS Code session JSON is not an object")
		return nil
	}
	return doc
}

func reportArtifactReadError(fp string, err error, diag *sources.Diagnostics) {
	if diag == nil {
		return
	}
	lowerErr := strings.ToLower(err.Error())
	limit := strings.Contains(lowerErr, "exceeds") || strings.Contains(lowerErr, "decompressed")
	if isCompressedName(fp) {
		if limit {
			diag.AddCount("parse-limit-reached", 1, "compressed VS Code session artifact exceeds size limit")
		} else if strings.Contains(lowerErr, "zstd") || strings.Contains(lowerErr, "decompress") || strings.Contains(lowerErr, "invalid") {
			diag.AddCount("zstd-decode-failed", 1, "compressed VS Code session artifact skipped")
		} else {
			diag.AddCount("unreadable-file", 1, "compressed VS Code session file unreadable")
		}
		return
	}
	if limit {
		diag.AddCount("parse-limit-reached", 1, "VS Code session artifact exceeds size limit")
		return
	}
	diag.AddCount("unreadable-file", 1, "VS Code session file unreadable")
}

func readArtifactBytes(fp string, diag *sources.Diagnostics) ([]byte, bool) {
	info, err := os.Lstat(fp)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "VS Code session file could not be inspected")
		return nil, false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-vscode-artifact", 1, "symlinked or non-regular VS Code session file refused")
		return nil, false
	}
	data, err := sources.ReadFileBounded(fp, maxFileBytes)
	if err != nil {
		reportArtifactReadError(fp, err, diag)
		return nil, false
	}
	return data, true
}

func streamJSONLFile(fp string, diag *sources.Diagnostics, fn func(map[string]any) bool) bool {
	if isCompressedName(fp) {
		data, err := sources.ReadFileBounded(fp, maxFileBytes)
		if err != nil {
			reportArtifactReadError(fp, err, diag)
			return false
		}
		return streamJSONL(bytes.NewReader(data), diag, fn)
	}
	info, err := os.Lstat(fp)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "VS Code session file could not be inspected")
		return false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-vscode-artifact", 1, "symlinked or non-regular VS Code session file refused")
		return false
	}
	if info.Size() > maxFileBytes {
		diag.AddCount("parse-limit-reached", 1, "VS Code session file exceeds size limit")
		return false
	}
	f, err := os.Open(fp)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "VS Code session file unreadable")
		return false
	}
	defer f.Close()
	return streamJSONL(f, diag, fn)
}

func streamJSONL(r io.Reader, diag *sources.Diagnostics, fn func(map[string]any) bool) bool {
	br := bufio.NewReaderSize(r, 64*1024)
	malformed := 0
	completed := true
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				var m map[string]any
				if !utf8.Valid(trimmed) || json.Unmarshal(trimmed, &m) != nil || m == nil {
					malformed++
				} else if !fn(m) {
					completed = false
					break
				}
			}
		}
		if err != nil {
			if err != io.EOF {
				if diag != nil {
					diag.AddCount("unreadable-file", 1, "VS Code session stream ended early")
				}
				completed = false
			}
			break
		}
	}
	if malformed > 0 && diag != nil {
		diag.AddCount("malformed-jsonl-line", malformed, "malformed JSONL lines skipped")
	}
	return completed
}

type crdtSeg struct {
	key     string
	idx     int
	isIndex bool
}

func replayChatJSONL(fp string, diag *sources.Diagnostics) map[string]any {
	var root any
	initialized := false
	ops := 0
	limitHit := false
	streamJSONLFile(fp, diag, func(m map[string]any) bool {
		ops++
		if ops > maxOps {
			if !limitHit {
				limitHit = true
				diag.AddCount("parse-limit-reached", 1, "additional VS Code CRDT operations skipped")
			}
			return false
		}
		kind64, ok := signedInt(m["kind"])
		if !ok {
			diag.AddCount("malformed-vscode-operation", 1, "VS Code CRDT operation kind invalid")
			return true
		}
		switch kind64 {
		case 0:
			value, exists := m["v"]
			if !exists {
				diag.AddCount("malformed-vscode-operation", 1, "VS Code CRDT initial operation missing value")
				return true
			}
			root = value
			initialized = true
		case 1, 2, 3:
			if !initialized {
				diag.AddCount("malformed-vscode-operation", 1, "VS Code CRDT operation missing initial state")
				return true
			}
			rawPath, ok := m["k"].([]any)
			if !ok || len(rawPath) == 0 {
				diag.AddCount("malformed-vscode-operation", 1, "VS Code CRDT operation path invalid")
				return true
			}
			path, ok := parseCRDTPath(rawPath)
			if !ok {
				diag.AddCount("malformed-vscode-operation", 1, "VS Code CRDT operation path invalid")
				return true
			}
			switch kind64 {
			case 1:
				value, exists := m["v"]
				if !exists {
					diag.AddCount("malformed-vscode-operation", 1, "VS Code CRDT set operation missing value")
					return true
				}
				nv, ok := crdtSet(root, path, value)
				if !ok {
					diag.AddCount("malformed-vscode-operation", 1, "VS Code CRDT set operation could not be applied")
					return true
				}
				root = nv
			case 2:
				var values []any
				if rawVal, exists := m["v"]; exists && rawVal != nil {
					arr, ok := rawVal.([]any)
					if !ok {
						diag.AddCount("malformed-vscode-operation", 1, "VS Code CRDT push values invalid")
						return true
					}
					values = arr
				}
				var startIndex *int
				if rawIdx, exists := m["i"]; exists && rawIdx != nil {
					idx64, ok := signedInt(rawIdx)
					if !ok || idx64 < 0 || idx64 > maxCRDTIndex {
						diag.AddCount("malformed-vscode-operation", 1, "VS Code CRDT push index invalid")
						return true
					}
					iv := int(idx64)
					startIndex = &iv
				}
				nv, ok := crdtPush(root, path, values, startIndex)
				if !ok {
					diag.AddCount("malformed-vscode-operation", 1, "VS Code CRDT push operation could not be applied")
					return true
				}
				root = nv
			case 3:
				root = crdtDelete(root, path)
			}
		default:
			diag.AddCount("malformed-vscode-operation", 1, "VS Code CRDT operation kind unsupported")
		}
		return true
	})
	if !initialized {
		return nil
	}
	doc, ok := root.(map[string]any)
	if !ok || doc == nil {
		diag.AddCount("malformed-session-json", 1, "VS Code session root is not an object")
		return nil
	}
	return doc
}

func parseCRDTPath(raw []any) ([]crdtSeg, bool) {
	if len(raw) == 0 || len(raw) > 64 {
		return nil, false
	}
	out := make([]crdtSeg, 0, len(raw))
	for _, segment := range raw {
		switch s := segment.(type) {
		case string:
			out = append(out, crdtSeg{key: s})
		case float64:
			if math.IsNaN(s) || math.IsInf(s, 0) || s < 0 || s != math.Trunc(s) || s > maxCRDTIndex {
				return nil, false
			}
			out = append(out, crdtSeg{idx: int(s), isIndex: true})
		case int:
			if s < 0 || s > maxCRDTIndex {
				return nil, false
			}
			out = append(out, crdtSeg{idx: s, isIndex: true})
		case int64:
			if s < 0 || s > maxCRDTIndex {
				return nil, false
			}
			out = append(out, crdtSeg{idx: int(s), isIndex: true})
		case json.Number:
			n, err := s.Int64()
			if err != nil || n < 0 || n > maxCRDTIndex {
				return nil, false
			}
			out = append(out, crdtSeg{idx: int(n), isIndex: true})
		default:
			return nil, false
		}
	}
	return out, true
}

func crdtSet(root any, path []crdtSeg, value any) (any, bool) {
	if len(path) == 0 {
		return value, true
	}
	seg := path[0]
	if !seg.isIndex {
		if root == nil {
			root = map[string]any{}
		}
		m, ok := root.(map[string]any)
		if !ok || m == nil {
			return root, false
		}
		nv, ok := crdtSet(m[seg.key], path[1:], value)
		if !ok {
			return root, false
		}
		m[seg.key] = nv
		return m, true
	}
	if seg.idx < 0 || seg.idx > maxCRDTIndex {
		return root, false
	}
	if root == nil {
		root = []any{}
	}
	arr, ok := root.([]any)
	if !ok {
		return root, false
	}
	for len(arr) <= seg.idx {
		arr = append(arr, nil)
	}
	nv, ok := crdtSet(arr[seg.idx], path[1:], value)
	if !ok {
		return root, false
	}
	arr[seg.idx] = nv
	return arr, true
}

func crdtPush(root any, path []crdtSeg, values []any, startIndex *int) (any, bool) {
	if len(path) == 0 {
		if root == nil {
			root = []any{}
		}
		arr, ok := root.([]any)
		if !ok {
			return root, false
		}
		return applyCRDTPushArray(arr, values, startIndex)
	}
	seg := path[0]
	if !seg.isIndex {
		if root == nil {
			root = map[string]any{}
		}
		m, ok := root.(map[string]any)
		if !ok || m == nil {
			return root, false
		}
		if len(path) == 1 {
			child := m[seg.key]
			if child == nil {
				child = []any{}
			}
			arr, ok := child.([]any)
			if !ok {
				return root, false
			}
			nv, ok := applyCRDTPushArray(arr, values, startIndex)
			if !ok {
				return root, false
			}
			m[seg.key] = nv
			return m, true
		}
		nv, ok := crdtPush(m[seg.key], path[1:], values, startIndex)
		if !ok {
			return root, false
		}
		m[seg.key] = nv
		return m, true
	}
	if seg.idx < 0 || seg.idx > maxCRDTIndex {
		return root, false
	}
	if root == nil {
		root = []any{}
	}
	arr, ok := root.([]any)
	if !ok {
		return root, false
	}
	for len(arr) <= seg.idx {
		arr = append(arr, nil)
	}
	if len(path) == 1 {
		child := arr[seg.idx]
		if child == nil {
			child = []any{}
		}
		target, ok := child.([]any)
		if !ok {
			return root, false
		}
		nv, ok := applyCRDTPushArray(target, values, startIndex)
		if !ok {
			return root, false
		}
		arr[seg.idx] = nv
		return arr, true
	}
	nv, ok := crdtPush(arr[seg.idx], path[1:], values, startIndex)
	if !ok {
		return root, false
	}
	arr[seg.idx] = nv
	return arr, true
}

func applyCRDTPushArray(arr []any, values []any, startIndex *int) ([]any, bool) {
	if startIndex != nil {
		if *startIndex < 0 || *startIndex > maxCRDTIndex {
			return arr, false
		}
		if *startIndex < len(arr) {
			arr = arr[:*startIndex]
		} else {
			for len(arr) < *startIndex {
				arr = append(arr, nil)
			}
		}
	}
	if len(values) > 0 {
		arr = append(arr, values...)
	}
	return arr, true
}

func crdtDelete(root any, path []crdtSeg) any {
	if len(path) == 0 {
		return root
	}
	seg := path[0]
	if !seg.isIndex {
		m, ok := root.(map[string]any)
		if !ok || m == nil {
			return root
		}
		if len(path) == 1 {
			delete(m, seg.key)
			return m
		}
		m[seg.key] = crdtDelete(m[seg.key], path[1:])
		return m
	}
	arr, ok := root.([]any)
	if !ok {
		return root
	}
	if seg.idx < 0 || seg.idx >= len(arr) {
		return root
	}
	if len(path) == 1 {
		arr[seg.idx] = nil
		return arr
	}
	arr[seg.idx] = crdtDelete(arr[seg.idx], path[1:])
	return arr
}

// ── chat session document parser ───────────────────────────────────

type chatSessionBuilder struct {
	sessionID           string
	extID               string
	fp                  string
	diag                *sources.Diagnostics
	scanner             *sources.PromptScanner
	turns               []contract.Turn
	drafts              []actionDraft
	seenCalls           map[string]bool
	startMS             int64
	endMS               int64
	actionLimitReported bool
	turnLimitReported   bool
}

type actionDraft struct {
	tsMS  int64
	order int
	idx   int
	event contract.ActionEvent
}

func buildChatSession(root map[string]any, fallbackID, fp string, mtimeMS int64, opts sources.ScanOpts) *contract.Session {
	diag := opts.Diagnostics
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	rawRequestsVal, exists := root["requests"]
	if !exists || rawRequestsVal == nil {
		return nil
	}
	rawRequests, ok := rawRequestsVal.([]any)
	if !ok {
		diag.AddCount("malformed-session-json", 1, "VS Code session requests field invalid")
		return nil
	}
	if len(rawRequests) == 0 {
		return nil
	}
	extID := strField(root, "sessionId")
	if extID == "" {
		extID = fallbackID
	}
	extID = strings.TrimSpace(extID)
	if extID == "" {
		return nil
	}
	if mtimeMS <= 0 {
		mtimeMS = sources.FileMTimeMS(fp)
	}
	if mtimeMS <= 0 {
		mtimeMS = time.Now().UTC().UnixMilli()
	}
	startMS, endMS := chatSessionBounds(root, rawRequests, mtimeMS)
	sessionID := sources.SessionID(slug, extID)
	b := &chatSessionBuilder{
		sessionID: sessionID,
		extID:     extID,
		fp:        fp,
		diag:      diag,
		scanner:   sources.NewPromptScanner(),
		seenCalls: map[string]bool{},
		startMS:   startMS,
		endMS:     endMS,
	}

	for idx, raw := range rawRequests {
		if idx >= maxTurns {
			if !b.turnLimitReported {
				b.turnLimitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional VS Code turns skipped")
			}
			break
		}
		turn, ok := b.parseRequest(raw, idx)
		if !ok {
			continue
		}
		b.turns = append(b.turns, turn)
	}
	if len(b.turns) == 0 {
		return nil
	}
	actions := finalizeActionDrafts(sessionID, b.drafts, diag)
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	return &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(extID, 200),
		Attribution:       opts.Attribution,
		StartedAt:         msToTS(startMS),
		EndedAt:           msToTS(endMS),
		Turns:             b.turns,
		Actions:           actions,
		PromptSecrets:     b.scanner.Hits(),
	}
}

func chatSessionBounds(root map[string]any, requests []any, mtimeMS int64) (int64, int64) {
	creation := positiveIntField(root, "creationDate")
	last := positiveIntField(root, "lastMessageDate")
	var minReq, maxReq int64
	hasReq := false
	for _, raw := range requests {
		req, ok := raw.(map[string]any)
		if !ok || req == nil {
			continue
		}
		for _, v := range []int64{positiveIntField(req, "timestamp"), positiveIntField(req, "responseTimestamp")} {
			if v > 0 {
				if !hasReq || v < minReq {
					minReq = v
				}
				if !hasReq || v > maxReq {
					maxReq = v
				}
				hasReq = true
			}
		}
		if ms := mapValue(req["modelState"]); ms != nil {
			if v := positiveIntField(ms, "completedAt"); v > 0 {
				if !hasReq || v < minReq {
					minReq = v
				}
				if !hasReq || v > maxReq {
					maxReq = v
				}
				hasReq = true
			}
		}
	}
	start := creation
	if start <= 0 {
		if hasReq {
			start = minReq
		} else if last > 0 {
			start = last
		} else {
			start = mtimeMS
		}
	}
	end := last
	if end <= 0 {
		if hasReq {
			end = maxReq
		} else if creation > 0 {
			end = creation
		} else if last > 0 {
			end = last
		} else {
			end = mtimeMS
		}
	}
	if start <= 0 {
		start = mtimeMS
	}
	if end <= 0 {
		end = start
	}
	if end < start {
		end = start
	}
	return start, end
}

func (b *chatSessionBuilder) parseRequest(raw any, index int) (contract.Turn, bool) {
	fallbackTurnID := redact.Cap(b.extID+":"+strconv.Itoa(index), 200)
	if raw == nil {
		tc := 0
		ts := b.endMS
		if ts <= 0 {
			ts = b.startMS
		}
		if ts <= 0 {
			ts = time.Now().UTC().UnixMilli()
		}
		return contract.Turn{
			TurnID:        fallbackTurnID,
			TS:            msToTS(ts),
			ToolCallCount: &tc,
		}, true
	}
	req, ok := raw.(map[string]any)
	if !ok || req == nil {
		b.diag.AddCount("malformed-vscode-request", 1, "VS Code request entry skipped")
		return contract.Turn{}, false
	}
	malformed := false
	if v, exists := req["message"]; exists && v != nil {
		switch m := v.(type) {
		case string:
		case map[string]any:
			if text, has := m["text"]; has && text != nil {
				if _, ok := text.(string); !ok {
					malformed = true
				}
			}
			if parts, has := m["parts"]; has && parts != nil {
				if _, ok := parts.([]any); !ok {
					malformed = true
				}
			}
		default:
			malformed = true
		}
	}
	if v, exists := req["response"]; exists && v != nil {
		switch v.(type) {
		case []any, string:
		default:
			malformed = true
		}
	}
	if v, exists := req["result"]; exists && v != nil {
		result, ok := v.(map[string]any)
		if !ok {
			malformed = true
		} else if meta, has := result["metadata"]; has && meta != nil {
			if _, ok := meta.(map[string]any); !ok {
				malformed = true
			}
		}
	}
	for _, key := range []string{"timestamp", "responseTimestamp", "promptTokens", "completionTokens", "lastCallCompletionTokens"} {
		if v, exists := req[key]; exists && v != nil {
			if _, ok := signedInt(v); !ok {
				malformed = true
			}
		}
	}
	if v, exists := req["requestId"]; exists && v != nil {
		if _, ok := v.(string); !ok {
			malformed = true
		}
	}
	if malformed {
		b.diag.AddCount("malformed-vscode-request", 1, "malformed VS Code request fields tolerated")
	}

	reqTS := positiveIntField(req, "timestamp")
	respTS := positiveIntField(req, "responseTimestamp")
	if respTS <= 0 {
		if ms := mapValue(req["modelState"]); ms != nil {
			respTS = positiveIntField(ms, "completedAt")
		}
	}
	turnTS := firstPositive(reqTS, respTS)
	if turnTS <= 0 {
		turnTS = b.endMS
	}
	if turnTS <= 0 {
		turnTS = b.startMS
	}
	if turnTS <= 0 {
		turnTS = time.Now().UTC().UnixMilli()
	}
	callFallbackTS := turnTS

	turnID := fallbackTurnID
	if requestID := strField(req, "requestId"); requestID != "" {
		turnID = redact.Cap(requestID, 200)
	}
	if turnID == "" {
		turnID = fallbackTurnID
	}

	b.scanRequestPrompt(req)

	resultMap := mapValue(req["result"])
	meta := mapValue(resultMap["metadata"])
	modelID := strField(req, "modelId")
	resolvedModel := strField(meta, "resolvedModel")
	modelName := firstNonEmpty(resolvedModel, modelID)
	provider := inferModelProvider(modelName, resolvedModel != "")
	inputTokens, outputTokens, cacheRead, cacheWrite := requestUsage(req)
	toolCount := b.parseResponseParts(req, turnID, callFallbackTS, respTS)

	tc := toolCount
	return contract.Turn{
		TurnID:           turnID,
		TS:               msToTS(turnTS),
		ModelProvider:    redact.Cap(redact.Text(provider), 200),
		ModelSlug:        redact.Cap(redact.Text(modelName), 200),
		InputTokens:      nonNeg(inputTokens),
		OutputTokens:     nonNeg(outputTokens),
		CacheReadTokens:  nonNeg(cacheRead),
		CacheWriteTokens: nonNeg(cacheWrite),
		ToolCallCount:    &tc,
	}, true
}

func humanPromptRequest(req map[string]any) bool {
	if req == nil {
		return false
	}
	if boolField(req, "isSystemInitiated") || boolField(req, "isHidden") ||
		boolField(req, "hiddenFromTranscript") || boolField(req, "requestHiddenFromTranscript") {
		return false
	}
	if strField(req, "requestSource") != "" || strField(req, "confirmation") != "" ||
		strField(req, "systemInitiatedLabel") != "" {
		return false
	}
	return true
}

func (b *chatSessionBuilder) scanRequestPrompt(req map[string]any) {
	if !humanPromptRequest(req) {
		return
	}
	msg := req["message"]
	switch v := msg.(type) {
	case string:
		b.scanner.ScanText(v)
	case map[string]any:
		if v == nil {
			return
		}
		if text, ok := v["text"].(string); ok && strings.TrimSpace(text) != "" {
			b.scanner.ScanText(text)
			return
		}
		parts, ok := v["parts"].([]any)
		if !ok {
			return
		}
		var text strings.Builder
		for _, rawPart := range parts {
			part, ok := rawPart.(map[string]any)
			if !ok || part == nil {
				continue
			}
			kind := strings.ToLower(strings.TrimSpace(strField(part, "kind")))
			if kind != "text" {
				continue
			}
			partText, ok := part["text"].(string)
			if !ok || strings.TrimSpace(partText) == "" {
				continue
			}
			if text.Len() > 0 {
				text.WriteByte('\n')
			}
			text.WriteString(partText)
		}
		if text.Len() > 0 {
			b.scanner.ScanText(text.String())
		}
	}
}

func requestUsage(req map[string]any) (in, out, cacheRead, cacheWrite int64) {
	meta := mapValue(mapValue(req["result"])["metadata"])
	var mtIn, mtOut, mtRead, mtWrite int64
	if totals, ok := req["modelTotals"].([]any); ok {
		for _, raw := range totals {
			m, ok := raw.(map[string]any)
			if !ok || m == nil {
				continue
			}
			mtIn += nonNeg(firstPositive(intField(m, "inputTokens"), intField(m, "input_tokens")))
			mtOut += nonNeg(firstPositive(intField(m, "outputTokens"), intField(m, "output_tokens")))
			mtRead += nonNeg(firstPositive(intField(m, "cachedTokens"), intField(m, "cacheReadTokens"), intField(m, "cache_read_tokens")))
			mtWrite += nonNeg(firstPositive(intField(m, "cacheWriteTokens"), intField(m, "cacheCreationTokens"), intField(m, "cache_creation_input_tokens")))
		}
	}
	latest := mapValue(req["latestModelCall"])
	if latest == nil {
		latest = mapValue(meta["latestModelCall"])
	}
	in = firstPositive(
		intField(req, "promptTokens"),
		mtIn,
		intField(meta, "promptTokens"),
		intField(meta, "inputTokens"),
		intField(meta, "input_tokens"),
	)
	out = firstPositive(
		intField(req, "completionTokens"),
		intField(req, "lastCallCompletionTokens"),
		mtOut,
		intField(latest, "outputTokens"),
		intField(meta, "outputTokens"),
		intField(meta, "completionTokens"),
	)
	cacheRead = firstPositive(
		mtRead,
		intField(meta, "cachedTokens"),
		intField(meta, "cacheReadTokens"),
		intField(meta, "cache_read_tokens"),
		intField(req, "cachedTokens"),
		intField(req, "cacheReadTokens"),
		intField(latest, "cacheReadTokens"),
	)
	cacheWrite = firstPositive(
		intField(latest, "cacheWriteTokens"),
		intField(meta, "cacheWriteTokens"),
		intField(meta, "cacheCreationTokens"),
		intField(meta, "cache_creation_input_tokens"),
		intField(req, "cacheWriteTokens"),
		mtWrite,
	)
	return
}

func inferModelProvider(modelName string, resolved bool) string {
	name := strings.TrimSpace(modelName)
	if name == "" {
		return ""
	}
	lower := strings.ToLower(name)
	if idx := strings.Index(lower, "/"); idx > 0 {
		prefix := strings.TrimSpace(lower[:idx])
		if prefix != "" {
			return prefix
		}
	}
	switch {
	case strings.Contains(lower, "claude"):
		return "anthropic"
	case strings.HasPrefix(lower, "gpt"), strings.HasPrefix(lower, "o1"), strings.HasPrefix(lower, "o3"),
		strings.HasPrefix(lower, "o4"), strings.HasPrefix(lower, "o5"):
		return "openai"
	case strings.Contains(lower, "gemini"):
		return "google"
	case strings.Contains(lower, "qwen"):
		return "alibaba"
	case strings.Contains(lower, "deepseek"):
		return "deepseek"
	case strings.Contains(lower, "grok"):
		return "xai"
	case strings.Contains(lower, "llama"):
		return "meta"
	case strings.Contains(lower, "mistral") || strings.Contains(lower, "mixtral"):
		return "mistral"
	case strings.Contains(lower, "command"):
		return "cohere"
	}
	_ = resolved
	return "copilot"
}

// ── response tool invocation parsing ───────────────────────────────

func (b *chatSessionBuilder) parseResponseParts(req map[string]any, turnID string, reqTS, respTS int64) int {
	rawResponse, exists := req["response"]
	if !exists || rawResponse == nil {
		return 0
	}
	parts, ok := rawResponse.([]any)
	if !ok {
		return 0
	}
	count := 0
	for partIdx, rawPart := range parts {
		if partIdx >= maxPartsPerRequest {
			b.diag.AddCount("parse-limit-reached", 1, "additional VS Code response parts skipped")
			break
		}
		part, ok := rawPart.(map[string]any)
		if !ok || part == nil {
			b.diag.AddCount("malformed-vscode-request", 1, "VS Code response part is not an object")
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(strField(part, "kind")))
		if kind != "toolinvocationserialized" && kind != "toolinvocation" {
			continue
		}
		rawName := strField(part, "toolId")
		if rawName == "" {
			rawName = strField(part, "toolName")
		}
		if rawName == "" {
			b.diag.AddCount("malformed-vscode-request", 1, "VS Code tool invocation without toolId skipped")
			continue
		}
		callID := strField(part, "toolCallId")
		if callID == "" {
			callID = "vscode:call:" + b.extID + ":" + strconv.Itoa(partIdx)
		}
		callKey := strings.ToLower(callID)
		if b.seenCalls[callKey] {
			continue
		}
		b.seenCalls[callKey] = true

		normName := normalizeVSCodeToolName(rawName)
		rawInput := vscodeToolInput(normName, part)
		kindName, class, safeInput, signals := sources.Classify(normName, rawInput)
		subAgentID := redact.Cap(strField(part, "subAgentInvocationId"), 200)

		startedMS := positiveIntField(part, "startedAt")
		completedMS := positiveIntField(part, "completedAt")
		callMS := startedMS
		if callMS <= 0 {
			callMS = reqTS
		}
		if callMS <= 0 {
			callMS = b.endMS
		}
		if callMS <= 0 {
			callMS = time.Now().UTC().UnixMilli()
		}
		outcome := inspectToolPart(part)
		resultMS := completedMS
		if resultMS <= 0 {
			resultMS = outcome.resultTSMS
		}
		if resultMS <= 0 {
			resultMS = respTS
		}
		if resultMS <= 0 {
			resultMS = callMS
		}
		if resultMS < callMS {
			resultMS = callMS
		}

		callAction := contract.ActionEvent{
			EventID:     "pending",
			SessionID:   b.sessionID,
			TurnID:      turnID,
			TS:          msToTS(callMS),
			ToolName:    redact.Cap(rawName, 200),
			Kind:        kindName,
			ToolClass:   class,
			Input:       safeInput,
			RiskSignals: signals,
			EventType:   contract.DefaultEventType(kindName),
			ToolCallID:  redact.Cap(callID, 200),
			SubAgentID:  subAgentID,
			SourceType:  "artifact",
			Confidence:  "high",
			SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(b.fp, 1024)},
		}
		if kindName == "fetch" {
			callAction.TargetHost = sources.TargetHost(safeInput)
		}
		if kindName == "read" || kindName == "edit" || kindName == "write" {
			callAction.TargetPath = sources.TargetPath(safeInput)
		}
		if !b.addDraft(callMS, 0, callAction) {
			break
		}
		count++

		if !outcome.terminal {
			continue
		}
		exitCode := computeToolExit(kindName, outcome)
		duration := outcome.explicitDuration
		if duration == nil && startedMS > 0 && completedMS > 0 && completedMS > startedMS {
			delta := completedMS - startedMS
			if delta > 0 && delta <= maxDurationMS {
				duration = &delta
			}
		}
		resultType := "tool.result"
		if kindName == "bash" {
			resultType = "command.result"
		}
		resultAction := contract.ActionEvent{
			EventID:    "pending",
			SessionID:  b.sessionID,
			TurnID:     turnID,
			TS:         msToTS(resultMS),
			ToolName:   redact.Cap(rawName, 200),
			Kind:       kindName,
			ToolClass:  class,
			EventType:  resultType,
			ToolCallID: redact.Cap(callID, 200),
			SubAgentID: subAgentID,
			SourceType: "artifact",
			Confidence: "high",
			SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(b.fp, 1024)},
		}
		if exitCode != nil {
			v := *exitCode
			resultAction.ExitCode = &v
		}
		if duration != nil {
			v := *duration
			resultAction.DurationMS = &v
		}
		if !b.addDraft(resultMS, 1, resultAction) {
			break
		}
	}
	return count
}

func (b *chatSessionBuilder) addDraft(tsMS int64, order int, event contract.ActionEvent) bool {
	if len(b.drafts) >= maxActions {
		if !b.actionLimitReported {
			b.actionLimitReported = true
			b.diag.AddCount("parse-limit-reached", 1, "additional VS Code actions skipped")
		}
		return false
	}
	if event.TS == "" {
		event.TS = msToTS(tsMS)
	}
	b.drafts = append(b.drafts, actionDraft{tsMS: tsMS, order: order, idx: len(b.drafts), event: event})
	return true
}

func finalizeActionDrafts(sessionID string, drafts []actionDraft, diag *sources.Diagnostics) []contract.ActionEvent {
	sort.SliceStable(drafts, func(i, j int) bool {
		if drafts[i].tsMS != drafts[j].tsMS {
			return drafts[i].tsMS < drafts[j].tsMS
		}
		if drafts[i].order != drafts[j].order {
			return drafts[i].order < drafts[j].order
		}
		return drafts[i].idx < drafts[j].idx
	})
	if len(drafts) > maxActions {
		if diag != nil {
			diag.AddCount("parse-limit-reached", 1, "additional VS Code actions skipped")
		}
		drafts = drafts[:maxActions]
	}
	actions := make([]contract.ActionEvent, 0, len(drafts))
	for i, d := range drafts {
		a := d.event
		a.SessionID = sessionID
		a.Seq = i
		a.EventID = sources.EventID(sessionID, "vscode", i)
		if a.TS == "" {
			a.TS = msToTS(d.tsMS)
		}
		actions = append(actions, a)
	}
	return actions
}

type toolOutcome struct {
	terminal             bool
	resultDetailsPresent bool
	hasError             bool
	denied               bool
	skipped              bool
	cancelled            bool
	background           bool
	explicitExit         *int
	explicitDuration     *int64
	resultTSMS           int64
	text                 string
}

func inspectToolPart(part map[string]any) toolOutcome {
	var out toolOutcome
	tsd := mapValue(part["toolSpecificData"])
	if tsd != nil {
		if boolField(tsd, "isBackground") || boolField(tsd, "didContinueInBackground") {
			out.background = true
		}
		if st := mapValue(tsd["terminalCommandState"]); st != nil {
			if v, ok := intFieldOK(st, "exitCode"); ok && v >= math.MinInt32 && v <= math.MaxInt32 {
				code := int(v)
				out.explicitExit = &code
			}
			if v, ok := intFieldOK(st, "duration"); ok && v >= 0 && v <= maxDurationMS {
				out.explicitDuration = &v
			}
			if v := positiveIntField(st, "timestamp"); v > 0 {
				out.resultTSMS = v
			}
		}
		if tco := mapValue(tsd["terminalCommandOutput"]); tco != nil {
			collectOutputText(strField(tco, "text"), &out.text, 0)
		} else if s, ok := tsd["terminalCommandOutput"].(string); ok {
			collectOutputText(s, &out.text, 0)
		}
	}
	if v, exists := part["isConfirmed"]; exists && v != nil {
		switch confirmed := v.(type) {
		case bool:
			if !confirmed {
				out.denied = true
			}
		case map[string]any:
			if typ, ok := signedInt(confirmed["type"]); ok {
				switch typ {
				case 0:
					out.denied = true
				case 5:
					out.skipped = true
				}
			}
		}
	}
	if boolField(part, "isCanceled") || boolField(part, "isCancelled") || boolField(part, "isTimeout") {
		out.cancelled = true
	}
	if v, exists := part["resultError"]; exists && meaningfulJSONValue(v) {
		out.hasError = true
		collectOutputTextValue(v, &out.text, 0)
	}
	if v, exists := part["resultDetails"]; exists && v != nil {
		out.resultDetailsPresent = true
		switch rd := v.(type) {
		case map[string]any:
			if rd == nil {
				break
			}
			if boolField(rd, "isError") || boolField(rd, "error") {
				out.hasError = true
			}
			for _, key := range []string{"output", "stdout", "stderr", "error", "errorMessage", "error_message", "message", "result", "content"} {
				if inner, exists := rd[key]; exists && inner != nil {
					collectOutputTextValue(inner, &out.text, 0)
				}
			}
			if out.explicitExit == nil {
				for _, key := range []string{"exitCode", "exit_code", "returncode", "returnCode"} {
					if code, ok := intFieldOK(rd, key); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
						cv := int(code)
						out.explicitExit = &cv
						break
					}
				}
			}
			if out.explicitDuration == nil {
				for _, key := range []string{"durationMs", "duration_ms", "duration", "elapsedMs"} {
					if d, ok := intFieldOK(rd, key); ok && d >= 0 && d <= maxDurationMS {
						dv := d
						out.explicitDuration = &dv
						break
					}
				}
			}
		case string:
			collectOutputText(rd, &out.text, 0)
		}
	}
	if out.explicitExit == nil {
		for _, key := range []string{"exitCode", "exit_code", "returncode", "returnCode"} {
			if code, ok := intFieldOK(part, key); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
				cv := int(code)
				out.explicitExit = &cv
				break
			}
		}
	}
	if out.explicitDuration == nil {
		for _, key := range []string{"durationMs", "duration_ms", "duration", "elapsedMs"} {
			if d, ok := intFieldOK(part, key); ok && d >= 0 && d <= maxDurationMS {
				dv := d
				out.explicitDuration = &dv
				break
			}
		}
	}
	hasComplete := false
	complete := false
	if v, exists := part["isComplete"]; exists {
		if b, ok := v.(bool); ok {
			hasComplete = true
			complete = b
		}
	}
	stateTerminal := false
	if st := mapValue(part["state"]); st != nil {
		switch typ, _ := signedInt(st["type"]); typ {
		case 4, 5:
			stateTerminal = true
		}
		if reason := mapValue(st["reason"]); reason != nil {
			if typ, ok := signedInt(reason["type"]); ok {
				switch typ {
				case 0:
					out.denied = true
				case 5:
					out.skipped = true
				}
			}
		}
	}
	if hasComplete {
		out.terminal = complete
	} else {
		out.terminal = out.resultDetailsPresent || out.hasError || out.denied || out.skipped ||
			out.explicitExit != nil || out.explicitDuration != nil || out.resultTSMS > 0 || stateTerminal
	}
	if out.denied || out.skipped {
		out.terminal = true
	}
	if stateTerminal {
		out.terminal = true
	}
	return out
}

func computeToolExit(kind string, out toolOutcome) *int {
	if out.explicitExit != nil {
		v := *out.explicitExit
		return &v
	}
	if out.denied {
		v := 1
		return &v
	}
	if out.skipped {
		return nil
	}
	if code, ok := lastExitCode(out.text); ok {
		v := code
		return &v
	}
	if out.background || out.cancelled || noExitAcknowledgement(strings.ToLower(out.text)) {
		return nil
	}
	if out.hasError {
		v := 1
		return &v
	}
	if kind == "bash" {
		v := 0
		return &v
	}
	return nil
}

func collectOutputText(text string, dst *string, depth int) {
	if text == "" || depth > 8 || len(*dst) >= maxResultText {
		return
	}
	if len(*dst) > 0 {
		*dst += "\n"
	}
	remaining := maxResultText - len(*dst)
	if len(text) > remaining {
		text = text[:remaining]
	}
	*dst += text
}

func collectOutputTextValue(v any, dst *string, depth int) {
	if v == nil || depth > 8 || len(*dst) >= maxResultText {
		return
	}
	switch t := v.(type) {
	case string:
		collectOutputText(t, dst, depth+1)
	case json.Number:
		collectOutputText(t.String(), dst, depth+1)
	case []any:
		for _, item := range t {
			collectOutputTextValue(item, dst, depth+1)
		}
	case map[string]any:
		for _, key := range []string{"value", "text", "content", "output", "stdout", "stderr", "message", "error", "errorMessage", "error_message", "result", "response", "code", "body"} {
			if inner, exists := t[key]; exists && inner != nil {
				collectOutputTextValue(inner, dst, depth+1)
			}
		}
	}
}

func meaningfulJSONValue(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(x) != ""
	case bool:
		return x
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	default:
		return true
	}
}

func noExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background",
		"running in background",
		"moved to background",
		"timed out",
		"command timed out",
		"timeout",
		"timed_out",
		"terminated by signal",
		"process terminated by signal",
		"command was interrupted",
		"interrupted",
		"canceled",
		"cancelled",
		"killed",
		"aborted",
		"context canceled",
		"deadline exceeded",
		"exit code: <undefined",
		"exit code is undefined",
		"exit code is",
		"exit status is undefined",
		"exit status: unknown",
		"unknown exit code",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func lastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := exitCodeRe.FindAllStringSubmatch(text, -1)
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

// ── tool normalization / safe scalar inputs ────────────────────────

func normalizeVSCodeToolName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if lower == "" {
		return ""
	}
	// MCP tools may be spelled mcp__server__tool, mcp_server_tool, or mcp.server.tool.
	if strings.HasPrefix(lower, "mcp__") {
		return trimmed
	}
	if strings.HasPrefix(lower, "mcp_") || strings.HasPrefix(lower, "mcp.") {
		rest := lower[4:]
		rest = strings.TrimLeft(rest, "_.")
		if rest == "" {
			return "mcp"
		}
		return "mcp__" + rest
	}
	if strings.HasPrefix(lower, "copilot_") {
		lower = strings.TrimPrefix(lower, "copilot_")
	}
	switch {
	case strings.Contains(lower, "runinterminal") || strings.Contains(lower, "run_in_terminal") ||
		strings.Contains(lower, "terminal") || strings.Contains(lower, "shell") ||
		strings.Contains(lower, "bash") || strings.Contains(lower, "powershell") ||
		strings.Contains(lower, "execute_command") || strings.Contains(lower, "run_command") ||
		lower == "execute" || lower == "exec" || lower == "run":
		return "bash"
	case strings.Contains(lower, "applypatch") || strings.Contains(lower, "apply_patch") ||
		lower == "patch" || strings.Contains(lower, "patch"):
		return "apply_patch"
	case strings.Contains(lower, "replace") || strings.Contains(lower, "editfile") ||
		strings.Contains(lower, "edit_file") || strings.Contains(lower, "editnotebook") ||
		strings.Contains(lower, "insertedit") || strings.Contains(lower, "multiedit") ||
		lower == "edit":
		return "edit"
	case strings.Contains(lower, "createfile") || strings.Contains(lower, "create_file") ||
		strings.Contains(lower, "writefile") || strings.Contains(lower, "write_file") ||
		strings.Contains(lower, "newfile") || lower == "write":
		return "write"
	case strings.Contains(lower, "fetchwebpage") || strings.Contains(lower, "fetch_web") ||
		strings.Contains(lower, "webfetch") || strings.Contains(lower, "fetch_url") ||
		strings.Contains(lower, "openurl") || strings.Contains(lower, "http") ||
		lower == "fetch":
		return "FetchURL"
	case strings.Contains(lower, "websearch") || strings.Contains(lower, "web_search") ||
		strings.Contains(lower, "search_web"):
		return "web_fetch"
	case strings.Contains(lower, "readfile") || strings.Contains(lower, "read_file") ||
		strings.Contains(lower, "viewfile") || strings.Contains(lower, "getfile") ||
		strings.Contains(lower, "getnotebook") || strings.Contains(lower, "read") || lower == "view":
		return "read"
	case strings.Contains(lower, "searchcodebase") || strings.Contains(lower, "search_codebase") ||
		strings.Contains(lower, "codebase") || strings.Contains(lower, "grep") ||
		strings.Contains(lower, "search"):
		return "grep"
	case strings.Contains(lower, "findfiles") || strings.Contains(lower, "find_files") ||
		strings.Contains(lower, "listdirectory") || strings.Contains(lower, "list_dir") ||
		strings.Contains(lower, "file_search") || strings.Contains(lower, "glob") ||
		strings.Contains(lower, "find"):
		return "glob"
	case strings.Contains(lower, "subagent") || strings.Contains(lower, "agent") || strings.Contains(lower, "task"):
		return "subagent_actor"
	}
	return trimmed
}

var vscodeSafeInputKeys = []string{
	"command", "cmd", "commandLine", "command_line", "script", "argv",
	"filePath", "file_path", "absolutePath", "absolute_path", "path", "paths",
	"notebook_path", "notebookPath", "target_file", "targetFile", "directory",
	"dir_path", "url", "uri", "query", "queries", "pattern", "regex",
	"include", "includePattern", "glob", "filePattern", "search_term",
	"description", "subagent_type", "subagentType", "agent_type", "agentType",
	"agent_name", "agentName", "task_name", "question", "skill", "name", "id",
	"title", "mode", "cwd", "workdir", "operation", "offset", "limit",
	"server", "tool", "tool_name", "resource", "resource_uri", "target",
	"session_id", "shell_id", "task_id", "taskId", "artifact_id",
}

var vscodeMCPInputKeys = []string{
	"query", "queries", "file_path", "filePath", "absolute_path", "absolutePath",
	"path", "paths", "url", "uri", "pattern", "regex", "glob", "description",
	"name", "id", "target", "task_name", "session_id", "shell_id", "task_id",
	"taskId", "command", "cmd", "cwd", "workdir", "directory", "mode", "title",
	"server", "tool", "tool_name", "resource", "resource_uri", "operation",
	"skill", "question", "owner", "repo", "repository", "issue", "issue_number",
	"number", "branch", "base", "head", "ref", "state", "label", "labels",
	"milestone", "assignee", "filter", "limit", "offset",
}

func vscodeToolInput(toolName string, part map[string]any) string {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	if tsd := mapValue(part["toolSpecificData"]); tsd != nil {
		tsdKind := strings.ToLower(strings.TrimSpace(strField(tsd, "kind")))
		if tsdKind == "terminal" {
			if cmd := terminalCommandLine(tsd); cmd != "" {
				return cmd
			}
		}
		if tsdKind == "input" {
			if raw, exists := tsd["rawInput"]; exists && raw != nil {
				if input := extractVSCodeInput(lower, raw); input != "" {
					return input
				}
			}
		}
		if tsdKind == "" {
			if cmd := terminalCommandLine(tsd); cmd != "" && lower == "bash" {
				return cmd
			}
		}
	}
	if rd := mapValue(part["resultDetails"]); rd != nil {
		if raw, exists := rd["input"]; exists && raw != nil {
			if input := extractVSCodeInput(lower, raw); input != "" {
				return input
			}
		}
	}
	return ""
}

func terminalCommandLine(tsd map[string]any) string {
	if cl := mapValue(tsd["commandLine"]); cl != nil {
		// userEdited is the command that actually runs when present; never use
		// forDisplay/presentation overrides, which may differ from execution.
		for _, key := range []string{"userEdited", "toolEdited", "original"} {
			if s := scalarString(cl[key]); s != "" {
				return s
			}
		}
	}
	if s, ok := tsd["commandLine"].(string); ok && strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	if s := scalarString(tsd["command"]); s != "" {
		return s
	}
	return ""
}

func extractVSCodeInput(toolName string, raw any) string {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	isMCP := strings.HasPrefix(lower, "mcp__") || lower == "mcp"
	var args map[string]any
	var rawString string
	switch v := raw.(type) {
	case map[string]any:
		args = v
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return ""
		}
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			var parsed any
			if json.Unmarshal([]byte(trimmed), &parsed) == nil {
				switch p := parsed.(type) {
				case map[string]any:
					args = p
				case string:
					rawString = strings.TrimSpace(p)
				case []any:
					if lower == "bash" {
						if cmd := commandArrayValue(p); cmd != "" {
							return cmd
						}
					}
					return ""
				default:
					return ""
				}
			} else if lower == "apply_patch" || strings.Contains(lower, "patch") {
				return patchHeaderPath(trimmed)
			} else if lower == "bash" {
				return trimmed
			} else {
				return ""
			}
		} else {
			rawString = trimmed
		}
	case []any:
		if lower == "bash" {
			return commandArrayValue(v)
		}
		return ""
	default:
		return ""
	}

	if lower == "apply_patch" || strings.Contains(lower, "patch") {
		if args != nil {
			for _, key := range []string{"filePath", "file_path", "path"} {
				if s := scalarString(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"patchText", "patch_text", "patch", "input", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := patchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return patchHeaderPath(rawString)
	}

	if args == nil {
		if lower == "bash" && rawString != "" {
			return rawString
		}
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := scalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch lower {
	case "bash":
		if val, ok := args["command"]; ok {
			if s := commandValueONLY(val); s != "" {
				return s
			}
		}
		return get("cmd", "commandLine", "command_line", "script")
	case "read", "write", "edit":
		return get("filePath", "file_path", "absolutePath", "absolute_path", "path", "paths", "notebook_path", "notebookPath", "target_file", "targetFile")
	case "grep":
		return get("pattern", "regex", "query", "includePattern", "include", "glob", "filePattern", "path", "directory")
	case "glob":
		return get("pattern", "glob", "filePattern", "path", "directory")
	case "fetchurl":
		return get("url", "uri", "query")
	case "web_fetch":
		return get("query", "queries", "url", "uri")
	case "subagent_actor":
		return get("description", "name", "agent_name", "agentName", "subagent_type", "subagentType", "agent_type", "agentType", "task_name")
	}
	if qs, ok := args["questions"].([]any); ok {
		for _, rawQ := range qs {
			if q, ok := rawQ.(map[string]any); ok {
				if s := firstNonEmpty(scalarString(q["question"]), scalarString(q["title"])); s != "" {
					return s
				}
			}
		}
	}
	if isMCP {
		for _, key := range vscodeMCPInputKeys {
			if s := scalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	for _, key := range vscodeSafeInputKeys {
		if s := scalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func commandValueONLY(v any) string {
	switch c := v.(type) {
	case string:
		return strings.TrimSpace(c)
	case []any:
		return commandArrayValue(c)
	case map[string]any:
		for _, key := range []string{"command", "cmd", "script", "text", "value"} {
			if s := scalarString(c[key]); s != "" {
				return s
			}
		}
	}
	return ""
}

func commandArrayValue(arr []any) string {
	var parts []string
	for _, raw := range arr {
		switch item := raw.(type) {
		case string:
			parts = append(parts, item)
		case map[string]any:
			if s := firstNonEmpty(scalarString(item["value"]), scalarString(item["text"])); s != "" {
				parts = append(parts, s)
			}
		}
	}
	return strings.TrimSpace(strings.Join(parts, " "))
}

func patchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// ── extension transcript parser ─────────────────────────────────────

type transcriptCall struct {
	callID    string
	rawName   string
	kind      string
	class     string
	callTSMS  int64
	turnIdx   int
	draftIdx  int
	completed bool
}

type transcriptBuilder struct {
	extID               string
	fp                  string
	diag                *sources.Diagnostics
	scanner             *sources.PromptScanner
	turns               []contract.Turn
	turnTSMS            []int64
	drafts              []actionDraft
	calls               map[string]*transcriptCall
	callOrder           []string
	minTS               int64
	maxTS               int64
	hasTS               bool
	headerStartMS       int64
	pendingTurnID       string
	pendingTurnTS       int64
	pendingModel        string
	defaultModel        string
	activeTurnIdx       int
	seenEntry           bool
	recordCount         int
	limitReported       bool
	actionLimitReported bool
	turnLimitReported   bool
	synthSeq            int
}

func parseTranscriptFile(fp, fallbackID string, mtimeMS int64, opts sources.ScanOpts) *contract.Session {
	diag := opts.Diagnostics
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	if mtimeMS <= 0 {
		mtimeMS = sources.FileMTimeMS(fp)
	}
	if mtimeMS <= 0 {
		mtimeMS = time.Now().UTC().UnixMilli()
	}
	b := &transcriptBuilder{
		extID:         fallbackID,
		fp:            fp,
		diag:          diag,
		scanner:       sources.NewPromptScanner(),
		calls:         map[string]*transcriptCall{},
		activeTurnIdx: -1,
	}
	streamJSONLFile(fp, diag, func(m map[string]any) bool {
		b.recordCount++
		if b.recordCount > maxOps {
			if !b.limitReported {
				b.limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional VS Code transcript records skipped")
			}
			return false
		}
		b.processRecord(m)
		return true
	})
	if !b.seenEntry {
		return nil
	}
	extID := strings.TrimSpace(b.extID)
	if extID == "" {
		extID = strings.TrimSpace(fallbackID)
	}
	if extID == "" {
		return nil
	}
	startMS := mtimeMS
	endMS := mtimeMS
	if b.headerStartMS > 0 {
		startMS = b.headerStartMS
	}
	if b.hasTS {
		if b.headerStartMS <= 0 || b.minTS < startMS {
			startMS = b.minTS
		}
		endMS = b.maxTS
	} else if b.headerStartMS > 0 {
		endMS = b.headerStartMS
	}
	if startMS <= 0 {
		startMS = mtimeMS
	}
	if endMS <= 0 {
		endMS = startMS
	}
	if endMS < startMS {
		endMS = startMS
	}
	if len(b.turns) == 0 {
		totalCalls := 0
		for _, call := range b.calls {
			if call != nil {
				totalCalls++
			}
		}
		tc := totalCalls
		b.turns = append(b.turns, contract.Turn{
			TurnID:        "session_rollup",
			TS:            msToTS(endMS),
			ToolCallCount: &tc,
		})
	}
	sessionID := sources.SessionID(slug, extID)
	actions := finalizeActionDrafts(sessionID, b.drafts, diag)
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	return &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(extID, 200),
		Attribution:       opts.Attribution,
		StartedAt:         msToTS(startMS),
		EndedAt:           msToTS(endMS),
		Turns:             b.turns,
		Actions:           actions,
		PromptSecrets:     b.scanner.Hits(),
	}
}

func (b *transcriptBuilder) observeTS(ms int64) {
	if ms <= 0 {
		return
	}
	if !b.hasTS || ms < b.minTS {
		b.minTS = ms
	}
	if !b.hasTS || ms > b.maxTS {
		b.maxTS = ms
	}
	b.hasTS = true
}

func (b *transcriptBuilder) processRecord(m map[string]any) {
	typ := strings.ToLower(strings.TrimSpace(strField(m, "type")))
	if typ == "" {
		b.diag.AddCount("malformed-vscode-request", 1, "VS Code transcript record without type skipped")
		return
	}
	b.seenEntry = true
	tsMS, _ := parseTimeValue(m["timestamp"])
	b.observeTS(tsMS)
	data := mapValue(m["data"])
	if data == nil {
		data = map[string]any{}
	}
	switch typ {
	case "session.start":
		if sid := strField(data, "sessionId"); sid != "" {
			b.extID = sid
		}
		if startMS, ok := parseTimeValue(data["startTime"]); ok && startMS > 0 {
			b.headerStartMS = startMS
			b.observeTS(startMS)
		}
		if model := firstNonEmpty(strField(data, "model"), strField(data, "modelId")); model != "" {
			b.defaultModel = model
		}
	case "user.message":
		if !transcriptPromptExcluded(data) {
			if content, ok := data["content"].(string); ok {
				b.scanner.ScanText(content)
			}
		}
	case "assistant.turn_start":
		b.pendingTurnID = strField(data, "turnId")
		b.pendingTurnTS = tsMS
		if model := firstNonEmpty(strField(data, "model"), strField(data, "modelId")); model != "" {
			b.pendingModel = model
		}
	case "assistant.message":
		turnID := firstNonEmpty(b.pendingTurnID, strField(data, "turnId"), strField(data, "messageId"))
		model := firstNonEmpty(strField(data, "model"), strField(data, "modelId"), b.pendingModel, b.defaultModel)
		turnIdx, ok := b.startTranscriptTurn(tsMS, turnID, model)
		if !ok {
			return
		}
		b.pendingTurnID = ""
		b.pendingTurnTS = 0
		b.pendingModel = ""
		if rawReqs, ok := data["toolRequests"].([]any); ok {
			for _, rawReq := range rawReqs {
				req, ok := rawReq.(map[string]any)
				if !ok || req == nil {
					continue
				}
				callID := firstNonEmpty(strField(req, "toolCallId"), strField(req, "id"))
				name := firstNonEmpty(strField(req, "name"), strField(req, "toolName"))
				args := req["arguments"]
				if args == nil {
					args = req["args"]
				}
				b.addOrUpdateCall(callID, name, args, tsMS, turnIdx, false)
			}
		}
	case "tool.execution_start":
		callID := strField(data, "toolCallId")
		name := firstNonEmpty(strField(data, "toolName"), strField(data, "name"))
		args := data["arguments"]
		if args == nil {
			args = data["args"]
		}
		turnIdx := b.activeTurnIdx
		if turnIdx < 0 {
			if idx, ok := b.startTranscriptTurn(tsMS, b.pendingTurnID, firstNonEmpty(strField(data, "model"), b.pendingModel, b.defaultModel)); ok {
				turnIdx = idx
			}
		}
		b.addOrUpdateCall(callID, name, args, tsMS, turnIdx, true)
	case "tool.execution_complete":
		callID := strField(data, "toolCallId")
		name := firstNonEmpty(strField(data, "toolName"), strField(data, "name"))
		turnIdx := b.activeTurnIdx
		if turnIdx < 0 {
			if idx, ok := b.startTranscriptTurn(tsMS, b.pendingTurnID, b.defaultModel); ok {
				turnIdx = idx
			}
		}
		call := b.lookupCall(callID)
		if call == nil {
			call = b.addOrUpdateCall(callID, name, nil, tsMS, turnIdx, true)
		}
		if call == nil || call.completed {
			return
		}
		b.completeTranscriptCall(call, data, tsMS)
	case "assistant.turn_end":
		b.pendingTurnID = ""
		b.pendingTurnTS = 0
		b.pendingModel = ""
		b.activeTurnIdx = -1
	}
}

func transcriptPromptExcluded(data map[string]any) bool {
	if data == nil {
		return false
	}
	if boolField(data, "isSystemInitiated") || boolField(data, "isHidden") ||
		boolField(data, "hiddenFromTranscript") || boolField(data, "requestHiddenFromTranscript") {
		return true
	}
	if strField(data, "requestSource") != "" || strField(data, "confirmation") != "" ||
		strField(data, "systemInitiatedLabel") != "" {
		return true
	}
	return false
}

func (b *transcriptBuilder) startTranscriptTurn(tsMS int64, turnIDHint, model string) (int, bool) {
	if len(b.turns) >= maxTranscriptTurns {
		if !b.turnLimitReported {
			b.turnLimitReported = true
			b.diag.AddCount("parse-limit-reached", 1, "additional VS Code transcript turns skipped")
		}
		return -1, false
	}
	turnID := turnIDHint
	if turnID == "" {
		turnID = b.extID + ":" + strconv.Itoa(len(b.turns))
	}
	ts := tsMS
	if ts <= 0 {
		ts = b.pendingTurnTS
	}
	if ts <= 0 {
		if b.hasTS {
			ts = b.maxTS
		} else if b.headerStartMS > 0 {
			ts = b.headerStartMS
		} else {
			ts = time.Now().UTC().UnixMilli()
		}
	}
	modelName := strings.TrimSpace(model)
	if modelName == "" {
		modelName = b.defaultModel
	}
	tc := 0
	turn := contract.Turn{
		TurnID:        redact.Cap(turnID, 200),
		TS:            msToTS(ts),
		ModelProvider: redact.Cap(redact.Text(inferModelProvider(modelName, false)), 200),
		ModelSlug:     redact.Cap(redact.Text(modelName), 200),
		ToolCallCount: &tc,
	}
	if turn.TurnID == "" {
		turn.TurnID = "vscode:" + strconv.Itoa(len(b.turns))
	}
	b.turns = append(b.turns, turn)
	b.turnTSMS = append(b.turnTSMS, ts)
	b.activeTurnIdx = len(b.turns) - 1
	return b.activeTurnIdx, true
}

func (b *transcriptBuilder) lookupCall(callID string) *transcriptCall {
	if callID == "" {
		return nil
	}
	return b.calls[strings.ToLower(callID)]
}

func (b *transcriptBuilder) addOrUpdateCall(callID, rawName string, args any, tsMS int64, turnIdx int, fromExecution bool) *transcriptCall {
	rawName = strings.TrimSpace(rawName)
	if rawName == "" {
		return nil
	}
	if callID == "" {
		b.synthSeq++
		callID = "vscode:call:" + b.extID + ":" + strconv.Itoa(b.synthSeq)
	}
	key := strings.ToLower(callID)
	if existing := b.calls[key]; existing != nil {
		if fromExecution && tsMS > 0 {
			existing.callTSMS = tsMS
			if existing.draftIdx >= 0 && existing.draftIdx < len(b.drafts) {
				b.drafts[existing.draftIdx].tsMS = tsMS
				b.drafts[existing.draftIdx].event.TS = msToTS(tsMS)
			}
		}
		if rawName != "" {
			existing.rawName = rawName
			if existing.draftIdx >= 0 && existing.draftIdx < len(b.drafts) {
				b.drafts[existing.draftIdx].event.ToolName = redact.Cap(rawName, 200)
			}
		}
		if args != nil {
			call := existing
			updateCallActionInput(b, call, rawName, args)
		}
		return existing
	}
	if turnIdx < 0 || turnIdx >= len(b.turns) {
		return nil
	}
	if len(b.drafts) >= maxActions {
		if !b.actionLimitReported {
			b.actionLimitReported = true
			b.diag.AddCount("parse-limit-reached", 1, "additional VS Code transcript actions skipped")
		}
		return nil
	}
	callTS := tsMS
	if callTS <= 0 {
		callTS = b.turnTSMS[turnIdx]
	}
	if callTS <= 0 {
		callTS = b.fallbackTSMS()
	}
	normName := normalizeVSCodeToolName(rawName)
	rawInput := extractVSCodeInput(normName, args)
	kindName, class, safeInput, signals := sources.Classify(normName, rawInput)
	turnID := b.turns[turnIdx].TurnID
	callAction := contract.ActionEvent{
		EventID:     "pending",
		TurnID:      turnID,
		TS:          msToTS(callTS),
		ToolName:    redact.Cap(rawName, 200),
		Kind:        kindName,
		ToolClass:   class,
		Input:       safeInput,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kindName),
		ToolCallID:  redact.Cap(callID, 200),
		SourceType:  "artifact",
		Confidence:  "high",
		SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(b.fp, 1024)},
	}
	if kindName == "fetch" {
		callAction.TargetHost = sources.TargetHost(safeInput)
	}
	if kindName == "read" || kindName == "edit" || kindName == "write" {
		callAction.TargetPath = sources.TargetPath(safeInput)
	}
	draftIdx := len(b.drafts)
	b.drafts = append(b.drafts, actionDraft{tsMS: callTS, order: 0, idx: len(b.drafts), event: callAction})
	call := &transcriptCall{
		callID: callID, rawName: rawName, kind: kindName, class: class,
		callTSMS: callTS, turnIdx: turnIdx, draftIdx: draftIdx,
	}
	b.calls[key] = call
	b.callOrder = append(b.callOrder, key)
	if b.turns[turnIdx].ToolCallCount == nil {
		zero := 0
		b.turns[turnIdx].ToolCallCount = &zero
	}
	*b.turns[turnIdx].ToolCallCount++
	return call
}

func updateCallActionInput(b *transcriptBuilder, call *transcriptCall, rawName string, args any) {
	if call == nil || call.draftIdx < 0 || call.draftIdx >= len(b.drafts) {
		return
	}
	normName := normalizeVSCodeToolName(rawName)
	if normName == "" {
		normName = normalizeVSCodeToolName(call.rawName)
	}
	rawInput := extractVSCodeInput(normName, args)
	if rawInput == "" {
		return
	}
	kindName, class, safeInput, signals := sources.Classify(normName, rawInput)
	if safeInput == "" {
		return
	}
	event := &b.drafts[call.draftIdx].event
	event.Kind = kindName
	event.ToolClass = class
	event.Input = safeInput
	event.RiskSignals = signals
	event.EventType = contract.DefaultEventType(kindName)
	event.TargetHost = ""
	event.TargetPath = ""
	if kindName == "fetch" {
		event.TargetHost = sources.TargetHost(safeInput)
	}
	if kindName == "read" || kindName == "edit" || kindName == "write" {
		event.TargetPath = sources.TargetPath(safeInput)
	}
	call.kind = kindName
	call.class = class
}

func (b *transcriptBuilder) completeTranscriptCall(call *transcriptCall, data map[string]any, tsMS int64) {
	if call == nil || call.completed {
		return
	}
	if len(b.drafts) >= maxActions {
		if !b.actionLimitReported {
			b.actionLimitReported = true
			b.diag.AddCount("parse-limit-reached", 1, "additional VS Code transcript actions skipped")
		}
		return
	}
	call.completed = true
	var out toolOutcome
	if v, exists := data["success"]; exists {
		if ok, okBool := v.(bool); okBool && !ok {
			out.hasError = true
		}
	}
	if v, exists := data["error"]; exists && meaningfulJSONValue(v) {
		out.hasError = true
		collectOutputTextValue(v, &out.text, 0)
	}
	if v, exists := data["result"]; exists && v != nil {
		switch res := v.(type) {
		case map[string]any:
			if boolField(res, "isError") {
				out.hasError = true
			}
			for _, key := range []string{"content", "output", "text", "stdout", "stderr", "error", "errorMessage"} {
				if inner, exists := res[key]; exists && inner != nil {
					collectOutputTextValue(inner, &out.text, 0)
				}
			}
			if out.explicitExit == nil {
				for _, key := range []string{"exitCode", "exit_code", "returncode", "returnCode"} {
					if code, ok := intFieldOK(res, key); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
						cv := int(code)
						out.explicitExit = &cv
						break
					}
				}
			}
			if out.explicitDuration == nil {
				for _, key := range []string{"durationMs", "duration_ms", "duration"} {
					if d, ok := intFieldOK(res, key); ok && d >= 0 && d <= maxDurationMS {
						dv := d
						out.explicitDuration = &dv
						break
					}
				}
			}
			if boolField(res, "isBackground") || boolField(res, "background") {
				out.background = true
			}
			if se := mapValue(res["shellExecution"]); se != nil {
				if code, ok := intFieldOK(se, "exitCode"); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
					cv := int(code)
					out.explicitExit = &cv
				}
				if boolField(se, "isBackground") {
					out.background = true
				}
			}
		case string:
			collectOutputText(res, &out.text, 0)
		}
	}
	if out.explicitExit == nil {
		for _, key := range []string{"exitCode", "exit_code", "returncode", "returnCode"} {
			if code, ok := intFieldOK(data, key); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
				cv := int(code)
				out.explicitExit = &cv
				break
			}
		}
	}
	if out.explicitDuration == nil {
		for _, key := range []string{"durationMs", "duration_ms", "duration"} {
			if d, ok := intFieldOK(data, key); ok && d >= 0 && d <= maxDurationMS {
				dv := d
				out.explicitDuration = &dv
				break
			}
		}
	}
	if boolField(data, "isBackground") || boolField(data, "background") {
		out.background = true
	}
	if se := mapValue(data["shellExecution"]); se != nil {
		if code, ok := intFieldOK(se, "exitCode"); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
			cv := int(code)
			out.explicitExit = &cv
		}
		if boolField(se, "isBackground") {
			out.background = true
		}
	}
	if errObj := mapValue(data["error"]); errObj != nil {
		code := strings.ToLower(strField(errObj, "code"))
		switch code {
		case "denied", "rejected", "permission_denied":
			out.denied = true
		case "cancelled", "canceled", "timeout", "timed_out", "interrupted":
			out.cancelled = true
		}
	}
	status := strings.ToLower(strField(data, "status"))
	switch status {
	case "error", "failed", "failure":
		out.hasError = true
	case "denied", "rejected":
		out.denied = true
	case "cancelled", "canceled", "timeout", "timed_out":
		out.cancelled = true
	}
	resultTS := tsMS
	if resultTS <= 0 {
		resultTS = call.callTSMS
	}
	if resultTS <= 0 {
		resultTS = b.fallbackTSMS()
	}
	if resultTS < call.callTSMS {
		resultTS = call.callTSMS
	}
	exitCode := computeToolExit(call.kind, out)
	duration := out.explicitDuration
	if duration == nil && call.callTSMS > 0 && resultTS > call.callTSMS {
		delta := resultTS - call.callTSMS
		if delta > 0 && delta <= maxDurationMS {
			duration = &delta
		}
	}
	resultType := "tool.result"
	if call.kind == "bash" {
		resultType = "command.result"
	}
	resultAction := contract.ActionEvent{
		EventID:    "pending",
		TurnID:     b.turns[call.turnIdx].TurnID,
		TS:         msToTS(resultTS),
		ToolName:   redact.Cap(call.rawName, 200),
		Kind:       call.kind,
		ToolClass:  call.class,
		EventType:  resultType,
		ToolCallID: redact.Cap(call.callID, 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(b.fp, 1024)},
	}
	if exitCode != nil {
		v := *exitCode
		resultAction.ExitCode = &v
	}
	if duration != nil {
		v := *duration
		resultAction.DurationMS = &v
	}
	b.drafts = append(b.drafts, actionDraft{tsMS: resultTS, order: 1, idx: len(b.drafts), event: resultAction})
}

func (b *transcriptBuilder) fallbackTSMS() int64 {
	if b.hasTS && b.maxTS > 0 {
		return b.maxTS
	}
	if b.headerStartMS > 0 {
		return b.headerStartMS
	}
	return time.Now().UTC().UnixMilli()
}

// ── small value/time helpers ───────────────────────────────────────

func mapValue(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func scalarString(v any) string {
	switch s := v.(type) {
	case string:
		return strings.TrimSpace(s)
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

func scalarValue(v any) string {
	if s := scalarString(v); s != "" {
		return s
	}
	if arr, ok := v.([]any); ok {
		for _, item := range arr {
			if s := scalarString(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func strField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func boolField(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	if b, ok := m[key].(bool); ok {
		return b
	}
	return false
}

func signedInt(v any) (int64, bool) {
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
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			if math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) || f < math.MinInt64 || f > math.MaxInt64 {
				return 0, false
			}
			return int64(f), true
		}
	}
	return 0, false
}

func intField(m map[string]any, key string) int64 {
	if m == nil {
		return 0
	}
	v, ok := signedInt(m[key])
	if !ok || v < 0 {
		return 0
	}
	return v
}

func intFieldOK(m map[string]any, key string) (int64, bool) {
	if m == nil {
		return 0, false
	}
	v, exists := m[key]
	if !exists || v == nil {
		return 0, false
	}
	return signedInt(v)
}

func positiveIntField(m map[string]any, key string) int64 {
	v := intField(m, key)
	if v <= 0 {
		return 0
	}
	return v
}

func firstPositive(values ...int64) int64 {
	for _, v := range values {
		if v > 0 {
			return v
		}
	}
	return 0
}

func nonNeg(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func parseTimeValue(v any) (int64, bool) {
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return 0, false
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if tm, err := time.Parse(layout, s); err == nil {
				return tm.UTC().UnixMilli(), true
			}
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			if tm, ok := epochToMS(f); ok {
				return tm, true
			}
		}
	case float64:
		if tm, ok := epochToMS(t); ok {
			return tm, true
		}
	case int64:
		if t > 0 {
			return t, true
		}
	case int:
		if t > 0 {
			return int64(t), true
		}
	case json.Number:
		if f, err := t.Float64(); err == nil {
			if tm, ok := epochToMS(f); ok {
				return tm, true
			}
		}
	}
	return 0, false
}

func epochToMS(f float64) (int64, bool) {
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return 0, false
	}
	if f < 1e11 {
		return int64(math.Round(f * 1000)), true
	}
	return int64(math.Round(f)), true
}

func msToTS(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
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
	tm, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return false
	}
	return tm.UnixMilli() < sinceMillis
}
