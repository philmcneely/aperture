// JSONL transcript helpers shared by the file-based adapters. All reads
// are bounded; malformed lines are skipped, never fatal.
package sources

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// MaxLineBytes bounds one JSONL line (transcripts can carry huge blobs).
const MaxLineBytes = 4 * 1024 * 1024

// WalkJSONL collects .jsonl (and optionally .json) files under dir,
// bounded to maxFiles. Read-only; unreadable dirs are skipped.
func WalkJSONL(dir string, includeJSON bool, maxFiles int) []string {
	var out []string
	var walk func(string)
	walk = func(d string) {
		if len(out) >= maxFiles {
			return
		}
		entries, err := os.ReadDir(d)
		if err != nil {
			return
		}
		for _, e := range entries {
			if len(out) >= maxFiles {
				return
			}
			p := filepath.Join(d, e.Name())
			if e.IsDir() {
				walk(p)
			} else if strings.HasSuffix(e.Name(), ".jsonl") ||
				(includeJSON && strings.HasSuffix(e.Name(), ".json")) {
				out = append(out, p)
			}
		}
	}
	walk(dir)
	return out
}

// EachLine parses JSONL lines into generic maps, skipping malformed ones.
// fn returns false to stop early.
func EachLine(path string, fn func(map[string]any) bool) error {
	return EachLineWithDiagnostics(path, nil, fn)
}

// EachLineWithDiagnostics is EachLine with bounded parser diagnostics
// (malformed-line/read-error counts only — no content or paths).
func EachLineWithDiagnostics(path string, diag *Diagnostics, fn func(map[string]any) bool) error {
	f, err := os.Open(path)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "source file could not be opened")
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), MaxLineBytes)
	malformed := 0
	defer func() {
		if malformed > 0 {
			diag.AddCount("malformed-jsonl-line", malformed, "malformed JSONL lines skipped")
		}
	}()
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			malformed++
			continue
		}
		if !fn(m) {
			return nil
		}
	}
	if err := sc.Err(); err != nil {
		diag.AddCount("read-error", 1, "source stream ended early")
		return err
	}
	return nil
}

// Str extracts a string field (empty when absent/wrong type).
func Str(m map[string]any, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// Num extracts a numeric field as int64 (0 when absent/wrong type).
func Num(m map[string]any, key string) int64 {
	if v, ok := m[key]; ok {
		if f, ok := v.(float64); ok && f >= 0 {
			return int64(f)
		}
	}
	return 0
}

// Sub extracts a nested object (nil when absent/wrong type).
func Sub(m map[string]any, key string) map[string]any {
	if v, ok := m[key]; ok {
		if s, ok := v.(map[string]any); ok {
			return s
		}
	}
	return nil
}

// NormalizeTS accepts RFC3339 strings or epoch seconds/millis numbers and
// returns RFC3339 UTC ("" when unusable).
func NormalizeTS(v any) string {
	switch t := v.(type) {
	case string:
		if parsed, err := time.Parse(time.RFC3339Nano, t); err == nil {
			return parsed.UTC().Format(time.RFC3339)
		}
		return ""
	case float64:
		ms := int64(t)
		if ms < 1e12 {
			ms *= 1000
		}
		return time.UnixMilli(ms).UTC().Format(time.RFC3339)
	default:
		return ""
	}
}

// FileMTimeMS returns the file's mtime in millis (0 on error) — the
// watermark basis for mtime-cursor adapters.
func FileMTimeMS(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.ModTime().UnixMilli()
}

// PrimaryInput extracts the bounded scalar argument from a structured
// tool input: command beats path beats url beats pattern — "what did it
// run" is the investigator question.
func PrimaryInput(input any) string {
	switch v := input.(type) {
	case string:
		return v
	case map[string]any:
		for _, key := range []string{"command", "file_path", "filePath", "notebook_path", "path", "url", "query", "pattern", "description"} {
			if s, ok := v[key].(string); ok && strings.TrimSpace(s) != "" {
				return s
			}
			if arr, ok := v[key].([]any); ok {
				var parts []string
				allStr := true
				for _, x := range arr {
					if s, ok := x.(string); ok {
						parts = append(parts, s)
					} else {
						allStr = false
						break
					}
				}
				if allStr && len(parts) > 0 {
					return strings.Join(parts, " ")
				}
			}
		}
	}
	return ""
}
