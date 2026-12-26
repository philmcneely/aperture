// JSON/JSONL artifact helpers shared by the file-based adapters. All reads
// are bounded; malformed lines are skipped, never fatal. `.zst` artifacts are
// decompressed in memory with explicit compressed/decompressed limits.
package sources

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

// MaxLineBytes bounds one JSONL line (transcripts can carry huge blobs).
const MaxLineBytes = 4 * 1024 * 1024

const (
	maxZstdCompressedBytes = 64 * 1024 * 1024
	// MaxZstdJSONLBytes bounds a decompressed JSONL artifact.
	MaxZstdJSONLBytes = 32 * 1024 * 1024
)

// WalkJSONL collects .jsonl (and optionally .json) files under dir, including
// their .zst compressed variants, bounded to maxFiles. Read-only; unreadable
// dirs are skipped.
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
				continue
			}
			name := e.Name()
			if strings.HasSuffix(name, ".jsonl") || strings.HasSuffix(name, ".jsonl.zst") ||
				(includeJSON && (strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".json.zst"))) {
				out = append(out, p)
			}
		}
	}
	walk(dir)
	return out
}

// ReadFileBounded reads a regular file with a hard decompressed-size bound.
// Paths ending in .zst are streamed through a bounded zstd decoder.
func ReadFileBounded(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s: not a regular file", filepath.Base(path))
	}
	if strings.HasSuffix(strings.ToLower(path), ".zst") || strings.HasSuffix(strings.ToLower(path), ".zstd") {
		compressedLimit := maxBytes + 1024*1024
		if compressedLimit > maxZstdCompressedBytes {
			compressedLimit = maxZstdCompressedBytes
		}
		if info.Size() > compressedLimit {
			return nil, fmt.Errorf("%s: compressed artifact exceeds %d-byte limit", filepath.Base(path), compressedLimit)
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		dec, err := zstd.NewReader(f, zstd.WithDecoderMaxMemory(128<<20))
		if err != nil {
			return nil, fmt.Errorf("%s: zstd: %w", filepath.Base(path), err)
		}
		defer dec.Close()
		out, err := io.ReadAll(io.LimitReader(dec, maxBytes+1))
		if err != nil {
			return nil, fmt.Errorf("%s: zstd: %w", filepath.Base(path), err)
		}
		if int64(len(out)) > maxBytes {
			return nil, fmt.Errorf("%s: decompressed artifact exceeds %d-byte limit", filepath.Base(path), maxBytes)
		}
		return out, nil
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%s: exceeds %d-byte limit", filepath.Base(path), maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > maxBytes {
		return nil, fmt.Errorf("%s: exceeds %d-byte limit", filepath.Base(path), maxBytes)
	}
	return out, nil
}

// EachLine parses JSONL lines into generic maps, skipping malformed ones.
// fn returns false to stop early.
func EachLine(path string, fn func(map[string]any) bool) error {
	return EachLineWithDiagnostics(path, nil, fn)
}

// EachLineWithDiagnostics is EachLine with bounded parser diagnostics
// (malformed-line/read-error counts only — no content or paths). `.zst`
// JSONL artifacts are decompressed with a hard decompressed-size bound.
func EachLineWithDiagnostics(path string, diag *Diagnostics, fn func(map[string]any) bool) error {
	if strings.HasSuffix(strings.ToLower(path), ".zst") || strings.HasSuffix(strings.ToLower(path), ".zstd") {
		data, err := ReadFileBounded(path, MaxZstdJSONLBytes)
		if err != nil {
			diag.AddCount("zstd-decode-failed", 1, "compressed JSONL artifact skipped")
			return err
		}
		return scanJSONLines(bytes.NewReader(data), diag, fn)
	}
	f, err := os.Open(path)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "source file could not be opened")
		return err
	}
	defer f.Close()
	return scanJSONLines(f, diag, fn)
}

func scanJSONLines(r io.Reader, diag *Diagnostics, fn func(map[string]any) bool) error {
	sc := bufio.NewScanner(r)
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
