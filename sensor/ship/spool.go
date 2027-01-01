// Package ship implements the private local NDJSON spool and durable
// sealed-ingest shipper.
package ship

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aperture-security/aperture/sensor/records"
)

const (
	DefaultMaxSegmentBytes      int64 = 8 * 1024 * 1024
	DefaultMaxRecordsPerSegment       = 2000
	DefaultMaxPendingBytes      int64 = 256 * 1024 * 1024
	DefaultMaxPendingSegments         = 1000
)

// SpoolOptions bounds private NDJSON spool segments and pending storage.
type SpoolOptions struct {
	MaxSegmentBytes      int64
	MaxRecordsPerSegment int
	MaxPendingBytes      int64
	MaxPendingSegments   int
}

// Segment describes one immutable spool NDJSON file.
type Segment struct {
	Name string
	Size int64
}

// Spool is an append-only directory of immutable, mode-0600 NDJSON segment
// files. Each Append writes complete segments atomically; rotation happens
// by creating new segments at record/byte bounds.
type Spool struct {
	mu        sync.Mutex
	dir       string
	opts      SpoolOptions
	lastStamp int64
}

func normalizeSpoolOptions(opts SpoolOptions) (SpoolOptions, error) {
	if opts.MaxSegmentBytes == 0 {
		opts.MaxSegmentBytes = DefaultMaxSegmentBytes
	}
	if opts.MaxRecordsPerSegment == 0 {
		opts.MaxRecordsPerSegment = DefaultMaxRecordsPerSegment
	}
	if opts.MaxPendingBytes == 0 {
		opts.MaxPendingBytes = DefaultMaxPendingBytes
	}
	if opts.MaxPendingSegments == 0 {
		opts.MaxPendingSegments = DefaultMaxPendingSegments
	}
	if opts.MaxSegmentBytes < 64 {
		return SpoolOptions{}, fmt.Errorf("spool: max segment bytes must be >= 64")
	}
	if opts.MaxRecordsPerSegment < 1 {
		return SpoolOptions{}, fmt.Errorf("spool: max records per segment must be positive")
	}
	if opts.MaxPendingBytes < 1 || opts.MaxPendingSegments < 1 {
		return SpoolOptions{}, fmt.Errorf("spool: pending bounds must be positive")
	}
	return opts, nil
}

func OpenSpool(dir string, opts SpoolOptions) (*Spool, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("spool: directory required")
	}
	opts, err := normalizeSpoolOptions(opts)
	if err != nil {
		return nil, err
	}
	clean := filepath.Clean(dir)
	if info, err := os.Lstat(clean); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, fmt.Errorf("spool: path must be a real directory")
		}
	} else if os.IsNotExist(err) {
		if err := os.MkdirAll(clean, 0o700); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(clean, 0o700); err != nil {
			return nil, err
		}
	}
	return &Spool{dir: clean, opts: opts}, nil
}

// OpenSpoolReadOnly validates an existing spool directory without creating,
// chmodding, or otherwise mutating it.
func OpenSpoolReadOnly(dir string, opts SpoolOptions) (*Spool, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("spool: directory required")
	}
	opts, err := normalizeSpoolOptions(opts)
	if err != nil {
		return nil, err
	}
	clean := filepath.Clean(dir)
	info, err := os.Lstat(clean)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("spool: path must be a real directory")
	}
	return &Spool{dir: clean, opts: opts}, nil
}

func (s *Spool) Dir() string { return s.dir }

func validSegmentName(name string) bool {
	return name != "" && filepath.Base(name) == name && !strings.ContainsAny(name, `/\`) &&
		strings.HasPrefix(name, "spool-") && strings.HasSuffix(name, ".ndjson")
}

func (s *Spool) segmentsLocked() ([]Segment, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	out := make([]Segment, 0)
	for _, entry := range entries {
		name := entry.Name()
		if !validSegmentName(name) {
			continue
		}
		info, err := os.Lstat(filepath.Join(s.dir, name))
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("spool: segment %s must be a regular non-symlink file", name)
		}
		out = append(out, Segment{Name: name, Size: info.Size()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Segments lists immutable spool segments sorted oldest-first.
func (s *Spool) Segments() ([]Segment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.segmentsLocked()
}

// Stats returns pending segment count and bytes.
func (s *Spool) Stats() (count int, bytes int64, err error) {
	segs, err := s.Segments()
	if err != nil {
		return 0, 0, err
	}
	for _, seg := range segs {
		bytes += seg.Size
	}
	return len(segs), bytes, nil
}

// Remove deletes one acked segment. Missing segments are not an error.
func (s *Spool) Remove(name string) error {
	if !validSegmentName(name) {
		return fmt.Errorf("spool: invalid segment name %q", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(filepath.Join(s.dir, name)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

type spoolUnit struct {
	sessionHeader []byte
	lines         [][]byte
}

// Append validates records and writes them to new immutable segment file(s).
// Session records stay colocated with their events; when a large session
// spans segments the session header is repeated at each segment start so
// every segment is independently reconstructable.
func (s *Spool) Append(envelopes []records.Envelope) ([]string, error) {
	if len(envelopes) == 0 {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	units := make([]spoolUnit, 0)
	current := -1
	for i := range envelopes {
		line, err := records.MarshalLine(&envelopes[i])
		if err != nil {
			return nil, fmt.Errorf("spool record %d: %w", i, err)
		}
		switch envelopes[i].RecordType {
		case records.RecordSession:
			units = append(units, spoolUnit{sessionHeader: line, lines: [][]byte{line}})
			current = len(units) - 1
		case records.RecordEvent:
			if current < 0 {
				return nil, fmt.Errorf("spool record %d: event record without preceding session record", i)
			}
			units[current].lines = append(units[current].lines, line)
		default:
			units = append(units, spoolUnit{lines: [][]byte{line}})
			current = -1
		}
	}

	pendingSegments, pendingBytes, err := s.pendingStatsLocked()
	if err != nil {
		return nil, err
	}
	var names []string
	writeChunk := func(lines [][]byte) error {
		if len(lines) == 0 {
			return nil
		}
		var size int64
		for _, line := range lines {
			size += int64(len(line))
		}
		if pendingSegments+1 > s.opts.MaxPendingSegments {
			return fmt.Errorf("spool capacity exceeded: max %d pending segments; run `aperture-sensor ship`", s.opts.MaxPendingSegments)
		}
		if pendingBytes+size > s.opts.MaxPendingBytes {
			return fmt.Errorf("spool capacity exceeded: max %d pending bytes; run `aperture-sensor ship`", s.opts.MaxPendingBytes)
		}
		name, err := s.writeSegmentLocked(lines)
		if err != nil {
			return err
		}
		names = append(names, name)
		pendingSegments++
		pendingBytes += size
		return nil
	}

	var cur [][]byte
	var curBytes int64
	for _, unit := range units {
		var unitBytes int64
		for _, line := range unit.lines {
			unitBytes += int64(len(line))
		}
		unitFits := unitBytes <= s.opts.MaxSegmentBytes && len(unit.lines) <= s.opts.MaxRecordsPerSegment
		if unitFits {
			if len(cur) > 0 && (curBytes+unitBytes > s.opts.MaxSegmentBytes || len(cur)+len(unit.lines) > s.opts.MaxRecordsPerSegment) {
				if err := writeChunk(cur); err != nil {
					return names, err
				}
				cur, curBytes = nil, 0
			}
			cur = append(cur, unit.lines...)
			curBytes += unitBytes
			continue
		}
		if err := writeChunk(cur); err != nil {
			return names, err
		}
		cur, curBytes = nil, 0
		// Oversized unit: split at line boundaries, repeating the session
		// header for event chunks so each segment is self-contained.
		var header []byte
		body := unit.lines
		if unit.sessionHeader != nil && len(unit.lines) > 1 {
			header = unit.sessionHeader
			body = unit.lines[1:]
			if int64(len(header)) > s.opts.MaxSegmentBytes {
				return names, fmt.Errorf("spool: session header exceeds max segment bytes")
			}
		}
		var chunk [][]byte
		var chunkBytes int64
		startChunk := func() {
			chunk = nil
			chunkBytes = 0
			if header != nil {
				chunk = append(chunk, header)
				chunkBytes = int64(len(header))
			}
		}
		startChunk()
		headerOnly := func() bool { return header != nil && len(chunk) == 1 }
		for _, line := range body {
			lineBytes := int64(len(line))
			if lineBytes > s.opts.MaxSegmentBytes {
				return names, fmt.Errorf("spool: record exceeds max segment bytes (%d)", lineBytes)
			}
			if len(chunk) > 0 && (chunkBytes+lineBytes > s.opts.MaxSegmentBytes || len(chunk)+1 > s.opts.MaxRecordsPerSegment) {
				if headerOnly() {
					return names, fmt.Errorf("spool: session header plus one event exceeds segment bounds")
				}
				if err := writeChunk(chunk); err != nil {
					return names, err
				}
				startChunk()
				if headerOnly() && (chunkBytes+lineBytes > s.opts.MaxSegmentBytes || len(chunk)+1 > s.opts.MaxRecordsPerSegment) {
					return names, fmt.Errorf("spool: session header plus one event exceeds segment bounds")
				}
			}
			if len(chunk)+1 > s.opts.MaxRecordsPerSegment || chunkBytes+lineBytes > s.opts.MaxSegmentBytes {
				return names, fmt.Errorf("spool: record exceeds segment bounds")
			}
			chunk = append(chunk, line)
			chunkBytes += lineBytes
		}
		if err := writeChunk(chunk); err != nil {
			return names, err
		}
	}
	if len(cur) > 0 {
		if err := writeChunk(cur); err != nil {
			return names, err
		}
	}
	return names, nil
}

func (s *Spool) pendingStatsLocked() (int, int64, error) {
	segs, err := s.segmentsLocked()
	if err != nil {
		return 0, 0, err
	}
	var total int64
	for _, seg := range segs {
		total += seg.Size
	}
	return len(segs), total, nil
}

func (s *Spool) writeSegmentLocked(lines [][]byte) (string, error) {
	stamp := time.Now().UTC().UnixNano()
	if stamp <= s.lastStamp {
		stamp = s.lastStamp + 1
	}
	s.lastStamp = stamp
	var nonce [4]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	name := fmt.Sprintf("spool-%020d-%s.ndjson", stamp, hex.EncodeToString(nonce[:]))
	tmp, err := os.CreateTemp(s.dir, ".spool-*.tmp")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return "", err
		}
	}
	for _, line := range lines {
		if _, err := tmp.Write(line); err != nil {
			_ = tmp.Close()
			return "", err
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	finalPath := filepath.Join(s.dir, name)
	if err := os.Rename(tmpName, finalPath); err != nil {
		return "", err
	}
	cleanup = false
	return name, nil
}
